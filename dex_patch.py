#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""Pure-Python DEX patcher for PairIP-killed reflection stubs.

PairIP's removePairip killVM option neutralizes VMRunner, but the original
virtualized app methods (App/Activity/Service hooks) remain as stubs that load
a null java.lang.reflect.Method from a PairIP holder and crash on invoke().
This module rewrites those stub code_items in place with equivalent straight
Dalvik calls (super/hook helpers, or safe returns), keeping every offset,
string/type/method/field ID and code_off unchanged. Leftover instruction slots
are padded with nop. DEX checksum/signature are refreshed after patching.
"""
import hashlib
import struct
import zipfile
import zlib
from pathlib import Path

# ---- Dalvik opcodes used ----
OP_NOP = 0x00
OP_MOVE_OBJECT = 0x07
OP_RETURN_VOID = 0x0e
OP_RETURN_OBJECT = 0x11
OP_CONST_4 = 0x12
OP_IGET_OBJECT = 0x54
OP_INVOKE_VIRTUAL = 0x6e
OP_INVOKE_SUPER = 0x6f
OP_INVOKE_STATIC = 0x71
OP_SGET_OBJECT = 0x62

METHOD_INVOKE_TYPE = "Ljava/lang/reflect/Method;"


class DexError(ValueError):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _read_uleb(b, o):
    result = 0
    shift = 0
    while True:
        x = b[o]
        o += 1
        result |= (x & 0x7f) << shift
        if not (x & 0x80):
            return result, o
        shift += 7


class Dex:
    def __init__(self, data, super_map=None):
        if data[:4] != b"dex\n" or data[7] != 0:
            raise DexError("not a dex file")
        self.super_map = super_map or {}
        self.data = bytearray(data)
        b = self.data
        self.string_ids_size = _u32(b, 56)
        self.string_ids_off = _u32(b, 60)
        self.type_ids_size = _u32(b, 64)
        self.type_ids_off = _u32(b, 68)
        self.proto_ids_size = _u32(b, 72)
        self.proto_ids_off = _u32(b, 76)
        self.field_ids_size = _u32(b, 80)
        self.field_ids_off = _u32(b, 84)
        self.method_ids_size = _u32(b, 88)
        self.method_ids_off = _u32(b, 92)
        self.class_defs_size = _u32(b, 96)
        self.class_defs_off = _u32(b, 100)
        self.strings = [self._string(i) for i in range(self.string_ids_size)]
        self.types = [self.strings[_u32(b, self.type_ids_off + i * 4)]
                      for i in range(self.type_ids_size)]
        self.protos = [self._proto(i) for i in range(self.proto_ids_size)]
        self.fields = [self._field(i) for i in range(self.field_ids_size)]
        self.methods = [self._method(i) for i in range(self.method_ids_size)]
        self.method_lookup = {}
        for i, (cls, name, proto) in enumerate(self.methods):
            self.method_lookup.setdefault((cls, name, proto), i)
        self.field_types = {i: f[1] for i, f in enumerate(self.fields)}
        self.field_lookup = {}
        for i, (cls, typ, name) in enumerate(self.fields):
            self.field_lookup.setdefault((cls, name, typ), i)
        self.classes = self._classes()

    def _string(self, idx):
        off = _u32(self.data, self.string_ids_off + idx * 4)
        _utf16_len, p = _read_uleb(self.data, off)
        end = self.data.index(0, p)
        return bytes(self.data[p:end]).decode("utf-8", "replace")

    def _proto(self, idx):
        o = self.proto_ids_off + idx * 12
        shorty = _u32(self.data, o)
        ret = self.types[_u32(self.data, o + 4)]
        params_off = _u32(self.data, o + 8)
        params = []
        if params_off:
            n = _u32(self.data, params_off)
            for i in range(n):
                params.append(self.types[_u16(self.data, params_off + 4 + i * 2)])
        desc = "(" + "".join(params) + ")" + ret
        return desc

    def _field(self, idx):
        o = self.field_ids_off + idx * 8
        cls = self.types[_u16(self.data, o)]
        typ = self.types[_u16(self.data, o + 2)]
        name = self.strings[_u32(self.data, o + 4)]
        return cls, typ, name

    def _method(self, idx):
        o = self.method_ids_off + idx * 8
        cls = self.types[_u16(self.data, o)]
        proto = self.protos[_u16(self.data, o + 2)]
        name = self.strings[_u32(self.data, o + 4)]
        return cls, name, proto

    def _classes(self):
        out = {}
        b = self.data
        for i in range(self.class_defs_size):
            o = self.class_defs_off + i * 32
            cls_idx = _u32(b, o)
            access = _u32(b, o + 4)
            super_idx = _u32(b, o + 8)
            class_data_off = _u32(b, o + 24)
            name = self.types[cls_idx]
            super_name = self.types[super_idx] if super_idx != 0xFFFFFFFF else None
            info = {
                "name": name, "access": access, "super": super_name,
                "methods": {}, "fields": [], "method_count": 0,
                "class_data_off": class_data_off,
            }
            if class_data_off:
                self._read_class_data(info, class_data_off)
            out[name] = info
        return out

    def _read_class_data(self, info, off):
        b = self.data
        sf, off = _read_uleb(b, off)
        inf, off = _read_uleb(b, off)
        dm, off = _read_uleb(b, off)
        vm, off = _read_uleb(b, off)
        for count in (sf, inf):
            field_idx = 0
            for _ in range(count):
                diff, off = _read_uleb(b, off)
                _acc, off = _read_uleb(b, off)
                field_idx += diff
                if field_idx < len(self.fields):
                    info["fields"].append(self.fields[field_idx])
        for count, kind in ((dm, "direct"), (vm, "virtual")):
            method_idx = 0
            for _ in range(count):
                diff, off = _read_uleb(b, off)
                access, off = _read_uleb(b, off)
                code_off, off = _read_uleb(b, off)
                method_idx += diff
                if method_idx < len(self.methods):
                    cls, name, proto = self.methods[method_idx]
                    info["methods"][(name, proto)] = {
                        "idx": method_idx, "access": access,
                        "code_off": code_off, "kind": kind,
                    }
                    info["method_count"] += 1

    def is_subclass(self, cls_name, target):
        seen = set()
        cur = cls_name
        while cur and cur not in seen:
            if cur == target:
                return True
            seen.add(cur)
            c = self.classes.get(cur)
            if c:
                cur = c["super"]
            else:
                cur = self.super_map.get(cur)
        return False

    def method_idx(self, cls, name, proto):
        return self.method_lookup.get((cls, name, proto))

    def code_item(self, code_off):
        b = self.data
        regs, ins, outs, tries = struct.unpack_from("<HHHH", b, code_off)
        insns_size = _u32(b, code_off + 12)
        return regs, ins, outs, tries, insns_size, code_off + 16

    def write_code(self, code_off, units, outs_needed=0):
        regs, ins, outs, tries, insns_size, insns_off = self.code_item(code_off)
        if len(units) > insns_size:
            raise DexError(
                f"replacement needs {len(units)} units, code_item has {insns_size}")
        padded = list(units) + [OP_NOP] * (insns_size - len(units))
        for i, u in enumerate(padded):
            struct.pack_into("<H", self.data, insns_off + i * 2, u & 0xFFFF)
        if outs_needed > outs:
            struct.pack_into("<H", self.data, code_off + 4, outs_needed)

    def finalize(self):
        b = bytes(self.data)
        digest = hashlib.sha1(b[32:]).digest()
        self.data[12:32] = digest
        # header checksum covers signature + rest of file
        csum = zlib.adler32(bytes(self.data[12:])) & 0xFFFFFFFF
        struct.pack_into("<I", self.data, 8, csum)
        return bytes(self.data)


# ---- instruction encoders ----

def _i10x(op):
    return [op]


def _i12x(op, a, b):
    return [op | ((a & 0xF) << 8) | ((b & 0xF) << 12)]


def _i11n(op, a, imm):
    return [op | ((a & 0xF) << 8) | ((imm & 0xF) << 12)]


def _i21c(op, aa, bbbb):
    return [op | ((aa & 0xFF) << 8), bbbb & 0xFFFF]


def _i22c(op, a, b, cccc):
    return [op | ((a & 0xF) << 8) | ((b & 0xF) << 12), cccc & 0xFFFF]


def _invoke(op, args):
    n = len(args)
    r = list(args) + [0] * (5 - n)
    u0 = op | ((r[4] & 0xF) << 8) | ((n & 0xF) << 12)
    u2 = ((r[0] & 0xF) | ((r[1] & 0xF) << 4) |
          ((r[2] & 0xF) << 8) | ((r[3] & 0xF) << 12))
    return [u0, 0, u2]


def _invoke_build(op, meth_idx, regs):
    n = len(regs)
    if n > 5:
        raise DexError("use range invoke for >5 args")
    r = list(regs) + [0] * (5 - n)
    u0 = op | ((r[4] & 0xF) << 8) | ((n & 0xF) << 12)
    u2 = ((r[0] & 0xF) | ((r[1] & 0xF) << 4) |
          ((r[2] & 0xF) << 8) | ((r[3] & 0xF) << 12))
    return [u0, meth_idx & 0xFFFF, u2]


def _return_void():
    return [OP_RETURN_VOID]


def _return_null():
    # v0 = 0; return-object v0
    return [OP_CONST_4 | (0 << 8) | (0 << 12), OP_RETURN_OBJECT | (0 << 8)]


class Patcher:
    def __init__(self, dex):
        self.dex = dex
        self.stats = []

    def _is_pairip_holder(self, cls_name):
        c = self.dex.classes.get(cls_name)
        if not c or c["method_count"] != 0:
            return False
        return any(typ == METHOD_INVOKE_TYPE for _c, typ, _n in c["fields"])

    def _stub_methods(self):
        """Yield (class_info, (name, proto), method_info) for PairIP stubs."""
        b = self.dex.data
        for cls in self.dex.classes.values():
            for key, mi in cls["methods"].items():
                if not mi["code_off"] or mi["code_off"] + 16 > len(b):
                    continue
                _regs, _ins, _outs, _tries, insns_size, insns_off = \
                    self.dex.code_item(mi["code_off"])
                has_holder_sget = False
                has_method_invoke = False
                has_obj_array = False
                for k in range(insns_size):
                    off = insns_off + k * 2
                    if off + 2 > len(b):
                        break
                    unit = _u16(b, off)
                    op = unit & 0xFF
                    if op == OP_SGET_OBJECT:
                        fidx = _u16(b, off + 2) if k + 1 < insns_size else 0xFFFF
                        ftype = self.dex.field_types.get(fidx)
                        fcls = self.dex.fields[fidx][0] if fidx < len(self.dex.fields) else None
                        if ftype == METHOD_INVOKE_TYPE and (
                                fcls not in self.dex.classes or self._is_pairip_holder(fcls)):
                            has_holder_sget = True
                    elif op == 0x23:  # new-array
                        tidx = _u16(b, off + 2) if k + 1 < insns_size else 0xFFFF
                        if tidx < len(self.dex.types) and self.dex.types[tidx] == "[Ljava/lang/Object;":
                            has_obj_array = True
                    elif op in (OP_INVOKE_VIRTUAL, 0x72, 0x74, 0x78):
                        midx = _u16(b, off + 2) if k + 1 < insns_size else 0xFFFF
                        if midx < len(self.dex.methods):
                            mcls, mname, mproto = self.dex.methods[midx]
                            if (mcls == "Ljava/lang/reflect/Method;" and
                                    mname == "invoke"):
                                has_method_invoke = True
                if has_holder_sget and has_method_invoke and has_obj_array:
                    yield cls, key, mi

    def _find_helper_oncreate(self, cls, this_reg, bundle_reg):
        """Find an intact subclass helper that already does super+Hilt onCreate."""
        for (name, proto), mi in cls["methods"].items():
            if name.startswith("on") or proto != "(Landroid/os/Bundle;)V":
                continue
            if mi["access"] & 0x0008:  # static
                continue
            if not mi["code_off"]:
                continue
            # must not be a PairIP stub itself
            if self._method_has_holder_stub(mi["code_off"]):
                continue
            if self._code_calls_super_named(mi["code_off"], "onCreate"):
                midx = self.dex.method_idx(cls["name"], name, proto)
                if midx is not None:
                    return _invoke_build(OP_INVOKE_VIRTUAL, midx,
                                         [this_reg, bundle_reg])
        return None

    @staticmethod
    def _first_param_type(proto):
        if not proto.startswith("(") or proto[1] == ")":
            return None
        i = 1
        if proto[i] == "L":
            j = proto.index(";", i)
            return proto[i:j + 1]
        return proto[i]

    def _method_has_holder_stub(self, code_off):
        b = self.dex.data
        _regs, _ins, _outs, _tries, insns_size, insns_off = self.dex.code_item(code_off)
        for k in range(insns_size - 1):
            off = insns_off + k * 2
            if _u16(b, off) & 0xFF == OP_SGET_OBJECT:
                fidx = _u16(b, off + 2)
                if fidx < len(self.dex.fields):
                    fcls, ftyp, _fn = self.dex.fields[fidx]
                    if ftyp == METHOD_INVOKE_TYPE and (
                            fcls not in self.dex.classes or self._is_pairip_holder(fcls)):
                        return True
        return False

    def _code_opcodes(self, code_off):
        b = self.dex.data
        _regs, _ins, _outs, _tries, insns_size, insns_off = self.dex.code_item(code_off)
        return [_u16(b, insns_off + k * 2) & 0xFF for k in range(insns_size)]

    def _code_has_invoke_super(self, code_off):
        return OP_INVOKE_SUPER in self._code_opcodes(code_off)

    def _code_calls_super_named(self, code_off, target_name):
        b = self.dex.data
        _regs, _ins, _outs, _tries, insns_size, insns_off = self.dex.code_item(code_off)
        for k in range(insns_size - 1):
            off = insns_off + k * 2
            op = _u16(b, off) & 0xFF
            if op in (0x6f, 0x75):
                midx = _u16(b, off + 2)
                if midx < len(self.dex.methods) and self.dex.methods[midx][1] == target_name:
                    return True
        return False

    def _code_has_invoke_super_or_range(self, code_off):
        ops = self._code_opcodes(code_off)
        return 0x6f in ops or 0x75 in ops

    def _code_uses_method(self, code_off, target_midx):
        b = self.dex.data
        _regs, _ins, _outs, _tries, insns_size, insns_off = \
            self.dex.code_item(code_off)
        invoke_ops = {0x6e, 0x6f, 0x70, 0x71, 0x72,
                      0x74, 0x75, 0x76, 0x77, 0x78}
        for k in range(insns_size - 1):
            off = insns_off + k * 2
            if (_u16(b, off) & 0xFF) in invoke_ops and \
                    _u16(b, off + 2) == target_midx:
                return True
        return False

    def _find_app_field_init(self, cls, this_reg, regs, ins):
        """Find a Hilt-injected app field whose type has an idempotent a()V
        initializer calling Nope.init (e.g. Mojo's App.f -> Lnl8.a())."""
        if regs - ins < 1 or this_reg > 15:
            return None
        nope_init = self.dex.method_idx(
            "Lorg/nopeforge/Nope;", "init", "(Landroid/content/Context;)V")
        if nope_init is None:
            return None
        for fcls, ftyp, fname in cls["fields"]:
            if fcls != cls["name"]:
                continue
            tcls = self.dex.classes.get(ftyp)
            if not tcls:
                continue
            mi = tcls["methods"].get(("a", "()V"))
            if not mi or not mi["code_off"] or (mi["access"] & 0x0008):
                continue
            if not self._code_uses_method(mi["code_off"], nope_init):
                continue
            fidx = self.dex.field_lookup.get((cls["name"], fname, ftyp))
            midx = self.dex.method_idx(ftyp, "a", "()V")
            if fidx is not None and midx is not None:
                return fidx, ftyp, midx
        return None

    def _super_method(self, cls, name, proto, bundled_fallback=None):
        """Return invoke-super instruction units for direct super call."""
        candidates = []
        sup = cls["super"]
        if sup:
            candidates.append(sup)
        if bundled_fallback:
            candidates.append(bundled_fallback)
        candidates.append("Landroid/app/Activity;")
        candidates.append("Landroid/app/Service;")
        candidates.append("Landroid/app/Application;")
        for c in candidates:
            midx = self.dex.method_idx(c, name, proto)
            if midx is not None:
                return midx, c
        return None

    def _patch_super_call(self, cls, mi, name, proto, this_reg, b_reg=None,
                          fallback=None):
        res = self._super_method(cls, name, proto, fallback)
        if res is None:
            return None
        midx, _c = res
        args = [this_reg] if b_reg is None else [this_reg, b_reg]
        return _invoke_build(OP_INVOKE_SUPER, midx, args) + _return_void()

    def patch_one(self, cls, key, mi):
        name, proto = key
        regs, ins, _outs, _tries, _insns_size, _insns_off = \
            self.dex.code_item(mi["code_off"])
        this_reg = regs - ins
        arg_regs = [this_reg + i for i in range(ins)]
        body = None
        note = None

        if self.dex.is_subclass(cls["name"], "Landroid/app/Application;"):
            if name == "onCreate" and proto == "()V":
                super_body = self._patch_super_call(
                    cls, mi, "onCreate", "()V", this_reg)
                init = self._find_app_field_init(cls, this_reg, regs, ins)
                if super_body is not None and init is not None:
                    fidx, _ftyp, midx = init
                    body = (super_body[:-1] +
                            _i22c(OP_IGET_OBJECT, 0, this_reg, fidx) +
                            _invoke_build(OP_INVOKE_VIRTUAL, midx, [0]) +
                            _return_void())
                    note = "super Application.onCreate + field init a()"
                else:
                    body = super_body
                    note = "super Application.onCreate"
        elif self.dex.is_subclass(cls["name"], "Landroid/app/Service;"):
            if name == "onBind":
                body = _return_null()
                note = "return null binder"
            elif name == "onCreate" and proto == "()V":
                body = self._patch_super_call(
                    cls, mi, "onCreate", "()V", this_reg,
                    fallback="Landroid/app/Service;")
                note = "super Service.onCreate"
            elif name == "onDestroy" and proto == "()V":
                body = self._patch_super_call(
                    cls, mi, "onDestroy", "()V", this_reg,
                    fallback="Landroid/app/Service;")
                note = "super Service.onDestroy"
        elif self.dex.is_subclass(cls["name"], "Landroid/app/Activity;"):
            if name == "onCreate" and proto == "(Landroid/os/Bundle;)V":
                bundle_reg = this_reg + 1 if ins >= 2 else None
                if bundle_reg is not None:
                    helper = self._find_helper_oncreate(cls, this_reg, bundle_reg)
                    if helper is not None:
                        body = helper + _return_void()
                        note = "delegate to intact onCreate helper"
                    else:
                        # static bridge signature: (L<super>;Landroid/os/Bundle;)V
                        bm = self._find_static_bundle_bridge(cls)
                        if bm is not None:
                            midx, bproto = bm
                            body = _invoke_build(OP_INVOKE_STATIC, midx,
                                                 [this_reg, bundle_reg]) + _return_void()
                            note = "delegate to intact super bridge"
                        else:
                            body = self._patch_super_call(
                                cls, mi, "onCreate", proto, this_reg, bundle_reg,
                                fallback="Landroid/app/Activity;")
                            note = "super Activity.onCreate"
                else:
                    body = _return_void()
                    note = "return-void (no bundle reg)"
            elif name == "onDestroy" and proto == "()V":
                bm = self._find_static_destroy_bridge(cls)
                if bm is not None:
                    midx, bproto = bm
                    body = _invoke_build(OP_INVOKE_STATIC, midx, [this_reg]) + _return_void()
                    note = "delegate to intact onDestroy bridge"
                else:
                    body = self._patch_super_call(
                        cls, mi, "onDestroy", proto, this_reg,
                        fallback="Landroid/app/Activity;")
                    note = "super Activity.onDestroy"
            elif name in ("onResume", "onStart", "onPause", "onStop") and proto == "()V":
                body = self._patch_super_call(
                    cls, mi, name, proto, this_reg,
                    fallback="Landroid/app/Activity;")
                note = f"super Activity.{name}"
            elif name == "onActivityResult":
                body = _return_void() if proto.endswith(")V") else None
                note = "return-void"
        if body is None:
            # generic fallback by return type
            if proto.endswith(")V"):
                body = _return_void()
                note = "fallback return-void"
            elif proto.endswith(")Ljava/lang/Object;") or proto.endswith(";") or proto.endswith("]"):
                body = _return_null()
                note = "fallback return-null"
            elif proto.endswith(")Z") or proto.endswith(")I") or proto.endswith(")J") \
                    or proto.endswith(")B") or proto.endswith(")S") or proto.endswith(")C"):
                body = [OP_CONST_4 | (0 << 8) | (0 << 12),
                        {"Z": 0x0f, "I": 0x0a, "B": 0x0f, "S": 0x0f,
                         "C": 0x0f, "J": 0x10}[proto[-1]] | 0x00]
                # only v0 return for I/Z handled; fallback return-void otherwise
                if proto.endswith(")Z") or proto.endswith(")I"):
                    if proto.endswith(")I"):
                        body = [0x12, 0x0a]
                    else:
                        body = [0x12, 0x0f]
                else:
                    body = _return_void()
                note = "fallback return-zero/void"
            else:
                body = _return_void()
                note = "fallback return-void"
        # ensure call argument words fit outs_size
        max_args = 0
        k = 0
        while k < len(body):
            u = body[k]
            op = u & 0xFF
            if op in (OP_INVOKE_VIRTUAL, OP_INVOKE_SUPER, OP_INVOKE_STATIC, 0x72):
                max_args = max(max_args, (u >> 12) & 0xF)
                k += 3
            elif op == OP_IGET_OBJECT:
                k += 2
            else:
                k += 1
        self.dex.write_code(mi["code_off"], body, max_args)
        self.stats.append({
            "class": cls["name"], "method": name, "proto": proto,
            "note": note, "units": len(body),
        })

    def _find_static_bundle_bridge(self, cls):
        proto = "(Landroid/os/Bundle;)V"
        sup = cls["super"]
        for (name, p), mi in cls["methods"].items():
            if not name.startswith("onCreate") or not (mi["access"] & 0x0008):
                continue
            if not mi["code_off"] or self._method_has_holder_stub(mi["code_off"]):
                continue
            if not p.endswith("Landroid/os/Bundle;)V"):
                continue
            first = self._first_param_type(p)
            if first not in (cls["name"], sup):
                continue
            if not self._code_has_invoke_super_or_range(mi["code_off"]):
                continue
            midx = self.dex.method_idx(cls["name"], name, p)
            if midx is not None:
                return midx, p
        return None

    def _find_static_destroy_bridge(self, cls):
        sup = cls["super"]
        for (name, p), mi in cls["methods"].items():
            if not name.startswith("onDestroy") or not (mi["access"] & 0x0008):
                continue
            if not mi["code_off"] or self._method_has_holder_stub(mi["code_off"]):
                continue
            if not p.endswith(")V"):
                continue
            first = self._first_param_type(p)
            if first not in (cls["name"], sup, "Landroid/app/Activity;"):
                continue
            if not self._code_has_invoke_super_or_range(mi["code_off"]):
                continue
            midx = self.dex.method_idx(cls["name"], name, p)
            if midx is not None:
                return midx, p
        return None

    def run(self):
        for cls, key, mi in list(self._stub_methods()):
            self.patch_one(cls, key, mi)
        return self.stats


def collect_super_map(data):
    """Lightweight class->super descriptor map from one dex."""
    out = {}
    if data[:4] != b"dex\n" or data[7] != 0:
        return out
    string_ids_size = _u32(data, 56)
    string_ids_off = _u32(data, 60)
    type_ids_size = _u32(data, 64)
    type_ids_off = _u32(data, 68)
    class_defs_size = _u32(data, 96)
    class_defs_off = _u32(data, 100)

    def string(idx):
        off = _u32(data, string_ids_off + idx * 4)
        _n, p = _read_uleb(data, off)
        end = data.index(0, p)
        return bytes(data[p:end]).decode("utf-8", "replace")

    types = [string(_u32(data, type_ids_off + i * 4)) for i in range(type_ids_size)]
    for i in range(class_defs_size):
        o = class_defs_off + i * 32
        cidx = _u32(data, o)
        sidx = _u32(data, o + 8)
        if cidx < len(types) and sidx != 0xFFFFFFFF and sidx < len(types):
            out[types[cidx]] = types[sidx]
    return out


def patch_dex(data, super_map=None):
    dex = Dex(data, super_map)
    p = Patcher(dex)
    stats = p.run()
    if not stats:
        return data, []
    return dex.finalize(), stats


def patch_apk(apk_path, log=print):
    """Patch all PairIP reflection stubs in every dex of apk_path in place."""
    apk_path = Path(apk_path)
    tmp = apk_path.with_name(apk_path.name + ".patchtmp")
    total = []
    super_map = {}
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            if name.endswith(".dex"):
                data = z.read(name)
                if data[:4] == b"dex\n":
                    super_map.update(collect_super_map(data))
    with zipfile.ZipFile(apk_path) as zin, \
            zipfile.ZipFile(tmp, "w", allowZip64=True) as zout:
        for zi in zin.infolist():
            data = zin.read(zi.filename)
            if zi.filename.endswith(".dex") and data[:4] == b"dex\n":
                new_data, stats = patch_dex(data, super_map)
                if stats:
                    for s in stats:
                        log(f"dex patch: {zi.filename} {s['class']}.{s['method']}{s['proto']} -> {s['note']}")
                    total += stats
                    data = new_data
            zout.writestr(zi, data)
    tmp.replace(apk_path)
    return total
