#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""
arsc_merge.py — binary resources.arsc merger for APK splits

Merges a split APK's resources.arsc into the base APK's resources.arsc while
preserving every resource ID, config, key and value. Produces a canonical
dense table (type chunks rewritten with full offset arrays) so Android's
ResTable loader accepts it as a monolithic table.

Only Python stdlib. Handles:
  - shared global value string pool (split strings appended, TYPE_STRING remapped)
  - shared key string pool (split keys appended, entry keys remapped)
  - TypeSpec flags OR-merged; TypeSpec entryCount grown when needed
  - dense and sparse (FLAG_SPARSE) type chunks on input
  - simple and complex (bag/style) entries
  - matching (type, config) chunks merged; identical duplicates deduped;
    conflicting duplicates are reported and the split value replaces the base
    (caller can inspect stats['collisions'])
"""

import struct
import sys
from collections import defaultdict

RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202

TYPE_STRING = 0x03
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_DYNAMIC_ATTRIBUTE = 0x08

FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02

ENTRY_FLAG_COMPLEX = 0x0001
ENTRY_FLAG_COMPACT = 0x0008


class ArscError(Exception):
    pass


# ---------------------------------------------------------------------------
# string pools
# ---------------------------------------------------------------------------

def _read_len8(data, p):
    b = data[p]
    p += 1
    if b & 0x80:
        b = ((b & 0x7F) << 8) | data[p]
        p += 1
    return b, p


def _write_len8(n):
    if n > 0x7F:
        return bytes([0x80 | (n >> 8), n & 0xFF])
    return bytes([n])


def parse_string_pool(data, off):
    """Return dict with raw chunk info and decoded strings."""
    typ, hs, size = struct.unpack_from("<HHI", data, off)
    if typ != RES_STRING_POOL_TYPE:
        raise ArscError(f"expected string pool at {off}, got {typ:#x}")
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", data, off + 8
    )
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{string_count}I", data, off + hs)
    strings = []
    for o in offsets:
        p = off + strings_start + o
        if utf8:
            u16len, p = _read_len8(data, p)
            u8len, p = _read_len8(data, p)
            raw = data[p:p + u8len]
            strings.append(raw.decode("utf-8", "surrogatepass"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            raw = data[p:p + n * 2]
            strings.append(raw.decode("utf-16le", "surrogatepass"))
    style_offsets = []
    styles_raw = b""
    if style_count:
        style_offsets = list(struct.unpack_from(f"<{style_count}I", data, off + hs + 4 * string_count))
        styles_raw = data[off + styles_start:off + size]
    return {
        "strings": strings,
        "style_offsets": style_offsets,
        "styles_raw": styles_raw,
        "flags": flags,
        "orig_utf8": utf8,
        "size": size,
        "header_size": hs,
    }


def build_string_pool(strings, style_offsets=None, styles_raw=b"", style_count=0):
    """Build a UTF-8 string pool chunk from a list of str."""
    style_offsets = style_offsets or []
    data_buf = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(data_buf))
        raw = s.encode("utf-8", "surrogatepass")
        # UTF-16 code unit count
        u16 = len(s.encode("utf-16le", "surrogatepass")) // 2
        data_buf += _write_len8(u16)
        data_buf += _write_len8(len(raw))
        data_buf += raw
        data_buf.append(0)
    # pad strings region to 4-byte boundary
    while len(data_buf) % 4:
        data_buf.append(0)
    header_size = 28
    strings_start = header_size + 4 * len(strings) + 4 * style_count
    while strings_start % 4:
        strings_start += 1
    # padding bytes between offsets array and strings data (normally 0)
    pad_before_strings = strings_start - (header_size + 4 * len(strings) + 4 * style_count)
    styles_start = 0
    styles_pad = b""
    if style_count:
        styles_start = strings_start + len(data_buf)
        sraw = bytearray(styles_raw)
        while len(sraw) % 4:
            sraw.append(0)
        styles_pad = bytes(sraw)
    size = strings_start + len(data_buf) + len(styles_pad)
    out = bytearray()
    out += struct.pack("<HHI", RES_STRING_POOL_TYPE, header_size, size)
    out += struct.pack(
        "<IIIII", len(strings), style_count, 0x100, strings_start,
        styles_start if style_count else 0,
    )
    for o in offsets:
        out += struct.pack("<I", o)
    for o in style_offsets:
        out += struct.pack("<I", o)
    out += b"\x00" * pad_before_strings
    out += data_buf
    out += styles_pad
    assert len(out) == size, (len(out), size)
    return bytes(out)


# ---------------------------------------------------------------------------
# resource values / entries
# ---------------------------------------------------------------------------

def parse_value(data, p):
    size, res0, dtype, data_val = struct.unpack_from("<HBBI", data, p)
    return {"size": size, "res0": res0, "dtype": dtype, "data": data_val}, p + 8


def pack_value(v):
    return struct.pack("<HBBI", v["size"], v["res0"], v["dtype"], v["data"])


def parse_entry(data, ep):
    esz, eflags, key = struct.unpack_from("<HHI", data, ep)
    if eflags & ENTRY_FLAG_COMPACT:
        raise ArscError("compact ResTable_entry not supported")
    if eflags & ENTRY_FLAG_COMPLEX:
        if esz < 16:
            raise ArscError(f"complex entry header too small: {esz}")
        parent, count = struct.unpack_from("<II", data, ep + 8)
        mp = ep + esz
        maps = []
        for i in range(count):
            name = struct.unpack_from("<I", data, mp + i * 12)[0]
            val, _ = parse_value(data, mp + i * 12 + 4)
            maps.append((name, val))
        return {"flags": eflags, "key": key, "parent": parent, "maps": maps}
    val, _ = parse_value(data, ep + esz)
    return {"flags": eflags, "key": key, "value": val}


def pack_entry(e):
    if e["flags"] & ENTRY_FLAG_COMPLEX:
        maps = e["maps"]
        out = bytearray(struct.pack("<HHI", 16, e["flags"], e["key"]))
        out += struct.pack("<II", e["parent"], len(maps))
        for name, val in maps:
            out += struct.pack("<I", name)
            out += pack_value(val)
        return bytes(out)
    out = bytearray(struct.pack("<HHI", 8, e["flags"], e["key"]))
    out += pack_value(e["value"])
    return bytes(out)


def remap_entry(e, key_base_count, val_base_count, from_split):
    if not from_split:
        return e
    e2 = dict(e)
    e2["key"] = key_base_count + e["key"]

    def remap_val(v):
        v2 = dict(v)
        if v2["dtype"] == TYPE_STRING:
            v2["data"] = val_base_count + v2["data"]
        elif v2["dtype"] in (TYPE_DYNAMIC_REFERENCE, TYPE_DYNAMIC_ATTRIBUTE):
            # dynamic refs in a same-package split keep package id 0x7f; nothing to remap
            pass
        return v2

    if e2["flags"] & ENTRY_FLAG_COMPLEX:
        e2["maps"] = [(name, remap_val(val)) for name, val in e["maps"]]
    else:
        e2["value"] = remap_val(e["value"])
    return e2


# ---------------------------------------------------------------------------
# package parse
# ---------------------------------------------------------------------------

def parse_package(data, pkg_off):
    pkg_size = struct.unpack_from("<I", data, pkg_off + 4)[0]
    pkg_end = pkg_off + pkg_size
    pkg_type, pkg_hs = struct.unpack_from("<HH", data, pkg_off)
    if pkg_type != RES_TABLE_PACKAGE_TYPE:
        raise ArscError("not a package chunk")
    pkg_id = struct.unpack_from("<I", data, pkg_off + 8)[0]
    type_strings_off, last_pub_type, key_strings_off, last_pub_key = struct.unpack_from(
        "<IIII", data, pkg_off + 268
    )
    type_id_offset = 0
    if pkg_hs >= 288:
        type_id_offset = struct.unpack_from("<I", data, pkg_off + 284)[0]
    type_pool = parse_string_pool(data, pkg_off + type_strings_off)
    key_pool = parse_string_pool(data, pkg_off + key_strings_off)

    q = pkg_off + pkg_hs
    # skip the two pools to reach chunks
    while q < pkg_end:
        t, h, s = struct.unpack_from("<HHI", data, q)
        if t not in (RES_STRING_POOL_TYPE,):
            break
        q += s

    specs = {}  # tid -> {"res0":, "res1":, "flags": [..]}
    chunks = []  # ordered: ("spec", tid) / ("type", tid, cfg_bytes)
    type_chunks = {}  # (tid, cfg_bytes) -> {"entries": {idx: entry}, ...}
    for_append = {}
    while q < pkg_end:
        t, h, s = struct.unpack_from("<HHI", data, q)
        if s < 8:
            raise ArscError(f"bad chunk size {s} at {q}")
        if t == RES_TABLE_TYPE_SPEC_TYPE:
            tid = data[q + 8]
            res0 = data[q + 9]
            res1 = struct.unpack_from("<H", data, q + 10)[0]
            ec = struct.unpack_from("<I", data, q + 12)[0]
            flags = list(struct.unpack_from(f"<{ec}I", data, q + h))
            if tid in specs:
                raise ArscError(f"duplicate TypeSpec id {tid}")
            specs[tid] = {"res0": res0, "res1": res1, "flags": flags}
            chunks.append(("spec", tid))
        elif t == RES_TABLE_TYPE_TYPE_TYPE if False else t == RES_TABLE_TYPE_TYPE:
            tid, flags, res1, ec, es = struct.unpack_from("<BBHII", data, q + 8)
            cfg = bytes(data[q + 20:q + h])
            entries = {}
            if flags & FLAG_SPARSE:
                for i in range(ec):
                    idx, off = struct.unpack_from("<HH", data, q + h + i * 4)
                    ep = q + es + off * 4
                    entries[idx] = parse_entry(data, ep)
            elif flags & FLAG_OFFSET16:
                for i in range(ec):
                    off = struct.unpack_from("<H", data, q + h + i * 2)[0]
                    if off != 0xFFFF:
                        ep = q + es + off * 4
                        entries[i] = parse_entry(data, ep)
            else:
                for i in range(ec):
                    off = struct.unpack_from("<I", data, q + h + i * 4)[0]
                    if off != 0xFFFFFFFF:
                        ep = q + es + off
                        entries[i] = parse_entry(data, ep)
            key = (tid, cfg)
            if key in type_chunks:
                # merge duplicate chunk inside same table
                type_chunks[key]["entries"].update(entries)
            else:
                type_chunks[key] = {"entries": entries}
                chunks.append(("type", tid, cfg))
        q += s

    return {
        "pkg_id": pkg_id,
        "type_pool": type_pool,
        "key_pool": key_pool,
        "specs": specs,
        "chunks": chunks,
        "type_chunks": type_chunks,
        "header": bytes(data[pkg_off:pkg_off + pkg_hs]),
        "type_id_offset": type_id_offset,
        "last_pub_type": last_pub_type,
        "last_pub_key": last_pub_key,
    }


def parse_table(data):
    typ, hs, size = struct.unpack_from("<HHI", data, 0)
    if typ != RES_TABLE_TYPE:
        raise ArscError("not a resource table")
    pkg_count = struct.unpack_from("<I", data, 8)[0]
    if pkg_count != 1:
        raise ArscError(f"expected 1 package, got {pkg_count}")
    gpool = parse_string_pool(data, hs)
    p = hs
    while p < size:
        t, h, s = struct.unpack_from("<HHI", data, p)
        if t == RES_TABLE_PACKAGE_TYPE:
            pkg = parse_package(data, p)
            break
        p += s
    else:
        raise ArscError("package not found")
    return {"gpool": gpool, "pkg": pkg, "header_size": hs}


# ---------------------------------------------------------------------------
# merge
# ---------------------------------------------------------------------------

def merge_arsc(base_bytes, split_bytes):
    base = parse_table(base_bytes)
    split = parse_table(split_bytes)

    bp = base["pkg"]
    sp = split["pkg"]
    if bp["pkg_id"] != sp["pkg_id"]:
        raise ArscError(f"package id mismatch: {bp['pkg_id']:#x} vs {sp['pkg_id']:#x}")

    stats = {
        "base_global_strings": len(base["gpool"]["strings"]),
        "split_global_strings": len(split["gpool"]["strings"]),
        "base_keys": len(bp["key_pool"]["strings"]),
        "split_keys": len(sp["key_pool"]["strings"]),
        "added_chunks": 0,
        "added_entries": 0,
        "identical_duplicates": 0,
        "collisions": [],
    }

    # sanity: split type ids must exist in base type pool
    base_type_ids = set(bp["specs"]) | {tid for (tid, _) in bp["type_chunks"]}
    split_type_ids = set(sp["specs"]) | {tid for (tid, _) in sp["type_chunks"]}
    missing_types = split_type_ids - base_type_ids
    if missing_types:
        raise ArscError(f"split uses types not present in base: {sorted(missing_types)}")

    # --- global string pool ---
    base_gstrings = list(base["gpool"]["strings"])
    split_gstrings = list(split["gpool"]["strings"])
    val_base_count = len(base_gstrings)
    merged_gstrings = base_gstrings + split_gstrings
    gpool_chunk = build_string_pool(
        merged_gstrings,
        base["gpool"]["style_offsets"],
        base["gpool"]["styles_raw"],
        len(base["gpool"]["style_offsets"]),
    )

    # --- key string pool ---
    base_keys = list(bp["key_pool"]["strings"])
    split_keys = list(sp["key_pool"]["strings"])
    key_base_count = len(base_keys)
    merged_keys = base_keys + split_keys
    keypool_chunk = build_string_pool(merged_keys)

    # --- specs ---
    specs = {}
    all_tids = sorted(set(bp["specs"]) | set(sp["specs"]))
    for tid in all_tids:
        bs = bp["specs"].get(tid)
        ss = sp["specs"].get(tid)
        if bs is None:
            specs[tid] = {
                "res0": ss["res0"], "res1": ss["res1"], "flags": list(ss["flags"]),
            }
            continue
        flags = list(bs["flags"])
        if ss is not None:
            if len(ss["flags"]) > len(flags):
                flags.extend([0] * (len(ss["flags"]) - len(flags)))
            for i, f in enumerate(ss["flags"]):
                flags[i] |= f
        specs[tid] = {"res0": bs["res0"], "res1": bs["res1"], "flags": flags}

    # --- type chunks ---
    merged_chunks = {}
    chunk_order = []
    for key in bp["type_chunks"]:
        merged_chunks[key] = {
            "entries": {idx: remap_entry(e, key_base_count, val_base_count, False)
                        for idx, e in bp["type_chunks"][key]["entries"].items()}
        }
        chunk_order.append(key)

    for key, sc in sp["type_chunks"].items():
        tid, cfg = key
        if key in merged_chunks:
            dest = merged_chunks[key]["entries"]
        else:
            dest = {}
            merged_chunks[key] = {"entries": dest}
            chunk_order.append(key)
            stats["added_chunks"] += 1
        for idx, e in sc["entries"].items():
            e2 = remap_entry(e, key_base_count, val_base_count, True)
            if idx in dest:
                if dest[idx] == e2:
                    stats["identical_duplicates"] += 1
                else:
                    stats["collisions"].append((tid, cfg.hex()[:32], idx))
                    dest[idx] = e2
            else:
                dest[idx] = e2
                stats["added_entries"] += 1

    # grow specs so dense chunks can cover every entry index
    for key in chunk_order:
        tid = key[0]
        entry_indices = merged_chunks[key]["entries"]
        if not entry_indices:
            continue
        need = max(entry_indices) + 1
        sp_spec = specs.get(tid)
        if sp_spec is None:
            # shouldn't happen; synthesize spec
            specs[tid] = {"res0": 0, "res1": 0, "flags": [0] * need}
        elif len(sp_spec["flags"]) < need:
            sp_spec["flags"].extend([0] * (need - len(sp_spec["flags"])))

    # --- emit package chunks ---
    def emit_spec(tid):
        spec = specs[tid]
        ec = len(spec["flags"])
        body = struct.pack("<BBHI", tid, spec["res0"], spec["res1"], ec)
        body += b"".join(struct.pack("<I", f) for f in spec["flags"])
        return struct.pack("<HHI", RES_TABLE_TYPE_SPEC_TYPE, 16, 8 + len(body)) + body

    def emit_type(tid, cfg, entries):
        ec = len(specs[tid]["flags"])
        offsets = [0xFFFFFFFF] * ec
        data_parts = bytearray()
        for idx in sorted(entries):
            offsets[idx] = len(data_parts)
            blob = pack_entry(entries[idx])
            data_parts += blob
            while len(data_parts) % 4:
                data_parts.append(0)
        header_size = 20 + len(cfg)
        entries_start = header_size + 4 * ec
        size = entries_start + len(data_parts)
        out = bytearray()
        out += struct.pack("<HHI", RES_TABLE_TYPE_TYPE, header_size, size)
        out += struct.pack("<BBHII", tid, 0, 0, ec, entries_start)
        out += cfg
        for o in offsets:
            out += struct.pack("<I", o)
        out += data_parts
        return bytes(out)

    # base chunk order; append split-only chunks after last chunk of their type
    ordered = []
    seen_chunk = set()
    base_chunk_set = set(bp["type_chunks"].keys())
    # determine last base chunk position per tid
    last_pos_for_tid = {}
    base_seq = []
    for item in bp["chunks"]:
        if item[0] == "spec":
            base_seq.append(item)
        else:
            key = ("type", item[1], item[2])
            base_seq.append(key)
    for i, item in enumerate(base_seq):
        if item[0] == "type":
            last_pos_for_tid[item[1]] = i
    extra_by_tid = defaultdict(list)
    for key in chunk_order:
        if key not in base_chunk_set:
            extra_by_tid[key[0]].append(key)

    out_pkg_chunks = bytearray()
    for i, item in enumerate(base_seq):
        if item[0] == "spec":
            tid = item[1]
            out_pkg_chunks += emit_spec(tid)
            # split might have spec-only type ids? handled next
        else:
            _, tid, cfg = item
            key = (tid, cfg)
            out_pkg_chunks += emit_type(tid, cfg, merged_chunks[key]["entries"])
            if last_pos_for_tid.get(tid) == i:
                for ek in extra_by_tid.pop(tid, []):
                    out_pkg_chunks += emit_type(ek[0], ek[1], merged_chunks[ek]["entries"])
    # any leftover extras (types only in split)
    for tid in sorted(extra_by_tid):
        if ("spec", tid) not in base_seq:
            out_pkg_chunks += emit_spec(tid)
        for ek in extra_by_tid[tid]:
            out_pkg_chunks += emit_type(ek[0], ek[1], merged_chunks[ek]["entries"])
    # types present only in split specs
    base_spec_ids = {tid for tid in bp["specs"]}
    for tid in sorted(specs):
        if tid not in base_spec_ids:
            out_pkg_chunks += emit_spec(tid)

    # --- package header + pools ---
    type_pool_bytes = base_bytes[
        _pkg_abs(base_bytes, base) + bp["type_pool"]["offset"] if False else 0:0
    ]
    # rebuild type pool bytes directly from base package using recorded offsets
    # (parse_package didn't retain raw offsets; re-extract from base bytes)
    base_pkg_off = _find_package_offset(base_bytes)
    type_off, _, key_off, _ = struct.unpack_from("<IIII", base_bytes, base_pkg_off + 268)
    type_pool_raw = base_bytes[base_pkg_off + type_off:base_pkg_off + type_off + bp["type_pool"]["size"]]

    pkg_header = bytearray(bp["header"])
    pkg_header[4:8] = b"\x00\x00\x00\x00"
    struct.pack_into("<I", pkg_header, 268, len(pkg_header))  # typeStrings
    struct.pack_into("<I", pkg_header, 272, len(bp["type_pool"]["strings"]) - 1)  # lastPublicType
    struct.pack_into("<I", pkg_header, 276, len(pkg_header) + len(type_pool_raw))  # keyStrings
    struct.pack_into("<I", pkg_header, 280, len(merged_keys) - 1)  # lastPublicKey

    pkg_body = bytes(pkg_header) + type_pool_raw + keypool_chunk + bytes(out_pkg_chunks)
    pkg_size = len(pkg_body)
    pkg_body = bytearray(pkg_body)
    struct.pack_into("<I", pkg_body, 4, pkg_size)
    pkg_body = bytes(pkg_body)

    # --- root table ---
    root_header_size = 12
    total = root_header_size + len(gpool_chunk) + len(pkg_body)
    out = bytearray()
    out += struct.pack("<HHII", RES_TABLE_TYPE, root_header_size, total, 1)
    out += gpool_chunk
    out += pkg_body
    stats["merged_size"] = len(out)
    stats["merged_global_strings"] = len(merged_gstrings)
    stats["merged_keys"] = len(merged_keys)
    stats["merged_type_chunks"] = len(merged_chunks)
    stats["merged_specs"] = len(specs)
    return bytes(out), stats


def _find_package_offset(data):
    _, hs, size = struct.unpack_from("<HHI", data, 0)
    p = hs
    while p < size:
        t, h, s = struct.unpack_from("<HHI", data, p)
        if t == RES_TABLE_PACKAGE_TYPE:
            return p
        p += s
    raise ArscError("package not found")


def _pkg_abs(*a, **k):
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv):
    if len(argv) != 4:
        print("usage: arsc_merge.py <base resources.arsc> <split resources.arsc> <out.arsc>", file=sys.stderr)
        return 2
    base_b = open(argv[1], "rb").read()
    split_b = open(argv[2], "rb").read()
    merged, stats = merge_arsc(base_b, split_b)
    with open(argv[3], "wb") as f:
        f.write(merged)
    print("merged:", stats)
    if stats["collisions"]:
        print(f"collisions: {len(stats['collisions'])}", file=sys.stderr)
        for c in stats["collisions"][:20]:
            print("  type=%d cfg=%s idx=%d" % c, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
