#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""Surgical binary-AndroidManifest (AXML) editor.

Strips pairip-named component elements that are nested inside another
pairip-named component element. Those nestings make the reseam bundle's
removePairip patch delete a parent before its child, so the child's handle
is already gone when .remove() runs on it -> "invalid or removed XML element".

Only the target element's START_ELEMENT..END_ELEMENT chunk range is dropped.
The string pool, resource map, namespaces and every other chunk are copied
byte-for-byte, so no string indices shift.
"""
import struct

COMPONENT_TAGS = {
    "activity", "activity-alias", "service", "receiver", "provider", "meta-data",
}
PAIRIP_PREFIX = "com.pairip."
ANDROID_URI = "http://schemas.android.com/apk/res/android"

RES_STRING_POOL = 0x0001
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
UTF8_FLAG = 0x100


class AxmlError(ValueError):
    pass


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def parse_string_pool(buf, off):
    """Return list of python strings for the chunk at `off`."""
    typ = _u16(buf, off)
    if typ != RES_STRING_POOL:
        raise AxmlError(f"expected string pool at {off}, got 0x{typ:04x}")
    header_size = _u16(buf, off + 2)
    chunk_size = _u32(buf, off + 4)
    string_count = _u32(buf, off + 8)
    style_count = _u32(buf, off + 12)
    flags = _u32(buf, off + 16)
    strings_start = _u32(buf, off + 20)
    is_utf8 = bool(flags & UTF8_FLAG)

    offsets_base = off + header_size
    string_data_base = off + strings_start
    out = []
    for i in range(string_count):
        soff = _u32(buf, offsets_base + i * 4)
        p = string_data_base + soff
        if is_utf8:
            # UTF-8: u8 char_len (varint), u8 byte_len (varint), bytes, \0
            def u8len(pos):
                b0 = buf[pos]
                if b0 & 0x80:
                    return ((b0 & 0x7F) << 8) | buf[pos + 1], pos + 2
                return b0, pos + 1
            _, p = u8len(p)          # char length (unused)
            blen, p = u8len(p)       # byte length
            s = buf[p:p + blen].decode("utf-8", "replace")
        else:
            # UTF-16: u16 char_len (varint), utf16 chars, \0
            clen = _u16(buf, p)
            p += 2
            if clen & 0x8000:
                clen = ((clen & 0x7FFF) << 16) | _u16(buf, p)
                p += 2
            s = buf[p:p + clen * 2].decode("utf-16-le", "replace")
        out.append(s)
    return out


def _iter_chunks(buf, start, end):
    """Yield (offset, type, header_size, size) for top-level chunks in [start,end)."""
    off = start
    while off + 8 <= end:
        typ = _u16(buf, off)
        hsize = _u16(buf, off + 2)
        size = _u32(buf, off + 4)
        if size < 8 or off + size > end:
            raise AxmlError(f"bad chunk size {size} at {off}")
        yield off, typ, hsize, size
        off += size


def _resolve(strings, idx):
    if idx < 0 or idx >= len(strings):
        return None
    return strings[idx]


def _typed_attrs(buf, off, strings):
    """Return {attr_name: (string_value|None, ns_idx, v_type, v_data)} for a
    START_ELEMENT chunk at `off`."""
    # chunk: header(8) line(4) comment(4) | attrExt: ns(4) name(4)
    #        attributeStart(2) attributeSize(2) attributeCount(2) id(2) class(2) style(2)
    body = off + 8
    attr_start = _u16(buf, body + 16)        # offset from attrExt start (off+16)
    attr_size = _u16(buf, body + 18)
    attr_count = _u16(buf, body + 20)
    out = {}
    # attributes begin at attrExt_start + attributeStart = (off+16) + attr_start
    a0 = off + 16 + attr_start
    for i in range(attr_count):
        a = a0 + i * attr_size
        a_ns = _u32(buf, a)
        a_name = _u32(buf, a + 4)
        a_raw = _u32(buf, a + 8)
        # typed value: size(2) res0(1) dataType(1) data(4) at a+12
        v_type = buf[a + 15]
        v_data = _u32(buf, a + 16)
        lname = _resolve(strings, a_name)
        # value: prefer raw string, else typed string
        if a_raw != 0xFFFFFFFF and a_raw < len(strings):
            val = strings[a_raw]
        elif v_type == 0x03 and v_data < len(strings):   # TYPE_STRING
            val = strings[v_data]
        else:
            val = None
        out[lname] = (val, a_ns, v_type, v_data)
    return out


def _element_info(buf, off, hsize, strings, android_uri_idx):
    """Return (tag, android_name, attr_pairs) for a START_ELEMENT chunk."""
    body = off + 8
    ns_idx = _u32(buf, body + 8)            # attrExt.ns
    name_idx = _u32(buf, body + 12)          # attrExt.name
    tag = _resolve(strings, name_idx)
    attrs = {k: (v[0], v[1]) for k, v in _typed_attrs(buf, off, strings).items()}
    return tag, attrs, ns_idx


TYPE_INT_DEC = 0x10


def _xml_scan_start(buf):
    """Return (strings, first_xml_chunk_offset, file_end) for a RES_XML buffer."""
    if len(buf) < 8 or _u16(buf, 0) != 0x0003:
        raise AxmlError("not a binary XML (RES_XML) file")
    pool_off = 8
    if _u16(buf, pool_off) != RES_STRING_POOL:
        raise AxmlError("first chunk is not a string pool")
    strings = parse_string_pool(buf, pool_off)
    file_end = _u32(buf, 4)
    if file_end > len(buf):
        file_end = len(buf)
    scan_off = 8
    while scan_off + 8 <= file_end:
        t = _u16(buf, scan_off)
        sz = _u32(buf, scan_off + 4)
        if t in (RES_XML_START_NAMESPACE, RES_XML_END_NAMESPACE,
                 RES_XML_START_ELEMENT, RES_XML_END_ELEMENT, RES_XML_CDATA):
            break
        scan_off += sz
    return strings, scan_off, file_end


def min_sdk(manifest_bytes):
    """Return <uses-sdk android:minSdkVersion="…"> as int, or None when the
    component declares no uses-sdk of its own."""
    buf = manifest_bytes
    strings, scan_off, file_end = _xml_scan_start(buf)
    for off, t, hs, sz in _iter_chunks(buf, scan_off, file_end):
        if t != RES_XML_START_ELEMENT:
            continue
        name_idx = _u32(buf, off + 8 + 12)      # attrExt.name
        if _resolve(strings, name_idx) != "uses-sdk":
            continue
        for lname, (_val, _ns, v_type, v_data) in _typed_attrs(buf, off, strings).items():
            if lname == "minSdkVersion" and v_type == TYPE_INT_DEC:
                return v_data
        return None
    return None


def strip_nested_pairip(manifest_bytes):
    """Return manifest_bytes with nested pairip component elements removed.

    An element qualifies for removal when:
      * its tag is a component tag (activity/service/.../meta-data)
      * its android:name starts with 'com.pairip.'
      * it has an ancestor that is itself a pairip-named component tag
    Only the topmost qualifying elements are cut (their subtrees swallow any
    deeper qualifying ones), so removal ranges never overlap.
    """
    buf = bytearray(manifest_bytes)
    strings, scan_off, file_end = _xml_scan_start(buf)

    android_uri_idx = None
    for i, s in enumerate(strings):
        if s == ANDROID_URI:
            android_uri_idx = i
            break

    remove_ranges = []
    stack = []          # entries: {'pairip': bool, 'qualifies': bool}
    pending_start = None
    pending_depth = 0

    for off, t, hs, sz in _iter_chunks(buf, scan_off, file_end):
        if pending_start is not None:
            if t == RES_XML_START_ELEMENT:
                pending_depth += 1
            elif t == RES_XML_END_ELEMENT:
                pending_depth -= 1
                if pending_depth == 0:
                    remove_ranges.append((pending_start, off + sz))
                    pending_start = None
            continue

        if t == RES_XML_START_ELEMENT:
            tag, attrs, _ = _element_info(buf, off, hs, strings, android_uri_idx)
            name_val = attrs.get("name", (None, None))[0]
            if name_val is None:
                # attribute may be stored without android ns match; try any 'name'
                name_val = None
            is_pairip_comp = (
                tag in COMPONENT_TAGS
                and isinstance(name_val, str)
                and name_val.startswith(PAIRIP_PREFIX)
            )
            has_pairip_ancestor = any(e["pairip"] for e in stack)
            qualifies = is_pairip_comp and has_pairip_ancestor
            topmost = qualifies and (not stack or not stack[-1]["qualifies"])
            if topmost:
                pending_start = off
                pending_depth = 1
                continue
            stack.append({"pairip": is_pairip_comp, "qualifies": qualifies})
        elif t == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()

    if pending_start is not None:
        raise AxmlError("unbalanced XML: target element never closed")

    if not remove_ranges:
        return bytes(buf)

    # rebuild: copy everything except the removed ranges
    out = bytearray()
    pos = 0
    for start, end in sorted(remove_ranges):
        out += buf[pos:start]
        pos = end
    out += buf[pos:]

    # rewrite the RES_XML header total-size field (offset 4) to the new length
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out)


PAIRIP_FACTORY = "com.pairip.vmencryption.KeyImportAppComponentFactory"
SAFE_FACTORY = "androidx.core.app.CoreComponentFactory"


def _encode_pool_string(s, is_utf8):
    if is_utf8:
        raw = s.encode("utf-8")
        clen = len(s)
        blen = len(raw)
        out = bytearray()
        if clen > 0x7F:
            out += bytes([(clen >> 8) | 0x80, clen & 0xFF])
        else:
            out.append(clen)
        if blen > 0x7F:
            out += bytes([(blen >> 8) | 0x80, blen & 0xFF])
        else:
            out.append(blen)
        out += raw + b"\x00"
        return bytes(out)
    raw = s.encode("utf-16-le")
    clen = len(raw) // 2
    out = bytearray()
    if clen > 0x7FFF:
        out += struct.pack("<HH", ((clen >> 16) & 0x7FFF) | 0x8000, clen & 0xFFFF)
    else:
        out += struct.pack("<H", clen)
    out += raw + b"\x00\x00"
    return bytes(out)


def _rewrite_string_pool(buf, pool_off, new_string):
    """Return (new_buf_without_chunk_size_shift, new_string_index, delta).

    Rebuilds the string pool at pool_off appending new_string when absent.
    Existing string bytes are copied verbatim; style data is preserved.
    """
    chunk_size = _u32(buf, pool_off + 4)
    string_count = _u32(buf, pool_off + 8)
    style_count = _u32(buf, pool_off + 12)
    flags = _u32(buf, pool_off + 16)
    strings_start = _u32(buf, pool_off + 20)
    styles_start = _u32(buf, pool_off + 24)
    header_size = _u16(buf, pool_off + 2)
    is_utf8 = bool(flags & UTF8_FLAG)

    strings = parse_string_pool(buf, pool_off)
    try:
        idx = strings.index(new_string)
        return bytes(buf), idx, 0
    except ValueError:
        pass
    idx = string_count

    old_offsets_base = pool_off + header_size
    old_data_base = pool_off + strings_start
    # raw string bytes span from first offset to styles/end of chunk
    data_end_abs = pool_off + chunk_size
    if style_count:
        data_end_abs = pool_off + styles_start
    raw_blob = bytearray()
    old_soffs = [_u32(buf, old_offsets_base + i * 4) for i in range(string_count)]
    new_soffs = []
    for i in range(string_count):
        start = old_data_base + old_soffs[i]
        if i + 1 < string_count:
            end = old_data_base + old_soffs[i + 1]
        else:
            end = data_end_abs
        new_soffs.append(len(raw_blob))
        raw_blob += buf[start:end]
    new_soffs.append(len(raw_blob))
    raw_blob += _encode_pool_string(new_string, is_utf8)

    new_string_count = string_count + 1
    new_strings_start = header_size + 4 * new_string_count + 4 * style_count
    new_strings_start = (new_strings_start + 3) & ~3

    style_offs_raw = b""
    style_blob = b""
    if style_count:
        old_style_offs = bytes(buf[old_offsets_base + 4 * string_count:
                                   old_offsets_base + 4 * string_count + 4 * style_count])
        style_offs_raw = old_style_offs
        style_blob = bytes(buf[pool_off + styles_start:pool_off + chunk_size])

    body = bytearray()
    body += struct.pack("<HHIIIIII", RES_STRING_POOL, header_size,
                        new_strings_start + len(raw_blob) + len(style_offs_raw) + len(style_blob),
                        new_string_count, style_count, flags,
                        new_strings_start, 0)
    for so in new_soffs:
        body += struct.pack("<I", so)
    body += style_offs_raw
    while len(body) < new_strings_start:
        body += b"\x00"
    body += raw_blob
    new_styles_start = new_strings_start + len(raw_blob)
    new_chunk_size = new_styles_start + len(style_offs_raw) + len(style_blob)
    # fix header fields now that styles_start is known
    struct.pack_into("<I", body, 4, new_chunk_size)
    struct.pack_into("<I", body, 24, new_styles_start if style_count else 0)
    if style_count:
        # style offsets are indexes into the style blob; unchanged
        body += style_blob
    # pad chunk size to 4 bytes (raw_blob ends on even/4 boundary normally)
    pad = (-len(body)) & 3
    if pad:
        body += b"\x00" * pad
    struct.pack_into("<I", body, 4, len(body))

    delta = len(body) - chunk_size
    out = bytearray()
    out += buf[:pool_off]
    out += body
    out += buf[pool_off + chunk_size:]
    return bytes(out), idx, delta


def rewrite_pairip_factory(manifest_bytes, value=SAFE_FACTORY):
    """Replace application/@android:appComponentFactory with `value`.

    pairip's removePairip patch strips the PairIP VM classes and components but
    leaves the KeyImportAppComponentFactory hook in the manifest. Without the
    Play-managed keystore alias that factory swaps in a placeholder app/activity
    that prompts Play for the VM key and bounces to the Play Store. Rewrite the
    manifest attribute to the stock CoreComponentFactory so the app starts
    normally after the VM is killed.
    """
    buf = bytes(manifest_bytes)
    strings, scan_off, file_end = _xml_scan_start(buf)
    cur = strings.index(value) if value in strings else None
    if cur is None:
        buf, cur, delta = _rewrite_string_pool(buf, 8, value)
        if delta:
            # chunks after the string pool shifted; update XML total size and rescan
            b = bytearray(buf)
            struct.pack_into("<I", b, 4, len(b))
            buf = bytes(b)
        strings, scan_off, file_end = _xml_scan_start(buf)

    out = bytearray(buf)
    found = False
    for off, t, hs, sz in _iter_chunks(out, scan_off, file_end):
        if t != RES_XML_START_ELEMENT:
            continue
        name_idx = _u32(out, off + 8 + 12)
        if _resolve(strings, name_idx) != "application":
            continue
        body = off + 8
        attr_start = _u16(out, body + 16)
        attr_size = _u16(out, body + 18)
        attr_count = _u16(out, body + 20)
        a0 = off + 16 + attr_start
        target = None
        for i in range(attr_count):
            a = a0 + i * attr_size
            a_name = _u32(out, a + 4)
            if _resolve(strings, a_name) == "appComponentFactory":
                target = a
                break
        if target is not None:
            # raw string index (or 0xFFFFFFFF) + typed value (TYPE_STRING)
            raw = _u32(out, target + 8)
            if raw != 0xFFFFFFFF:
                struct.pack_into("<I", out, target + 8, cur)
            out[target + 15] = 0x03
            struct.pack_into("<I", out, target + 16, cur)
            found = True
            break
        # attribute missing: append a new android:appComponentFactory entry
        ns_idx = strings.index(ANDROID_URI) if ANDROID_URI in strings else 0xFFFFFFFF
        name_str_idx = strings.index("appComponentFactory")
        entry = struct.pack("<IIIHBBI", ns_idx, name_str_idx, cur, 8, 0, 0x03, cur)
        if len(entry) != attr_size:
            entry = entry.ljust(attr_size, b"\x00")
        insert_at = a0 + attr_count * attr_size
        out[insert_at:insert_at] = entry
        struct.pack_into("<H", out, body + 20, attr_count + 1)
        struct.pack_into("<I", out, off + 4, sz + len(entry))
        struct.pack_into("<I", out, 4, len(out))
        found = True
        break

    if not found:
        raise AxmlError("no <application> element in manifest")
    struct.pack_into("<I", out, 4, len(out))
    return bytes(out)


if __name__ == "__main__":
    import sys
    data = open(sys.argv[1], "rb").read()
    res = strip_nested_pairip(data)
    open(sys.argv[2], "wb").write(res)
    print(f"{len(data)} -> {len(res)} bytes ({len(data) - len(res)} removed)")
