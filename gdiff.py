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
gdiff.py — IdentityCrisis GDIFF asset make/verify without Java.

Format expected by com.nothome.delta.GDiffPatcher (and IdentityCrisis runtime):
  gzip( int64_be target_size || int64_be target_crc32 || GDIFF stream )
GDIFF stream: magic D1 FF D1 FF 04, commands, EOF 0x00.
  literal: 1..246 = len; 247 + u16be len; 248 + i32be len
  copy:    249 u16 off + u8 len; 250 u16 off + u16 len; 251 u16 off + i32 len
           252 i32 off + u8 len; 253 i32 off + u16 len; 254 i32 off + i32 len
           255 i64 off + i32 len
`make` delegates delta generation to the bundled native `pdelta` helper, then
gzip-wraps with the size/crc header. `verify` reconstructs the target from the
signed APK prefix in pure Python and checks size, CRC32 and byte equality.
"""

import gzip
import io
import os
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class GDiffError(Exception):
    pass


def find_pdelta():
    cand = os.environ.get("PDELTA_BIN")
    if cand and Path(cand).exists():
        return cand
    p = shutil.which("pdelta")
    if p:
        return p
    for fb in (
        ROOT / "pdelta",
        ROOT / "bin" / "pdelta",
        ROOT.parent / "bin" / "pdelta",
    ):
        if fb.exists():
            return str(fb)
    return "pdelta"


def _crc32_file(path):
    crc = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            crc = zlib.crc32(b, crc)
    return crc & 0xFFFFFFFF


def make_delta(source_apk, limit, target_apk, out_path, pdelta=None):
    pdelta = pdelta or find_pdelta()
    source_apk = Path(source_apk)
    target_apk = Path(target_apk)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_path.with_name(out_path.name + ".raw")
    try:
        proc = subprocess.run(
            [str(pdelta), "make", str(source_apk), str(int(limit)), str(target_apk), str(raw_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if proc.returncode != 0:
            raise GDiffError(f"pdelta make failed: {(proc.stdout or '')[-300:]}")
        size = target_apk.stat().st_size
        crc = _crc32_file(target_apk)
        tmp_out = out_path.with_name(out_path.name + ".tmp")
        with open(tmp_out, "wb") as f:
            gz = gzip.GzipFile(filename="", mode="wb", fileobj=f, compresslevel=9, mtime=0)
            gz.write(struct.pack(">qq", size, crc))
            with open(raw_path, "rb") as rf:
                while True:
                    b = rf.read(1024 * 1024)
                    if not b:
                        break
                    gz.write(b)
            gz.close()
        os.replace(tmp_out, out_path)
        return out_path
    finally:
        try:
            raw_path.unlink()
        except OSError:
            pass


def _ld_be(buf, pos, fmt, size):
    if pos + size > len(buf):
        raise GDiffError("delta stream truncated")
    return struct.unpack_from(fmt, buf, pos)[0], pos + size


def verify_delta(signed_apk, delta_bytes, original_base, tmp_out):
    """Apply delta_bytes over raw bytes of signed_apk, write reconstructed file
    to tmp_out, and compare against original_base. Returns DeltaTool-style line.
    Raises GDiffError on malformed stream."""
    if isinstance(delta_bytes, (bytes, bytearray)):
        raw = gzip.decompress(bytes(delta_bytes))
    else:
        raw = gzip.decompress(Path(delta_bytes).read_bytes())
    if len(raw) < 16:
        raise GDiffError("delta too short")
    want_size, want_crc = struct.unpack_from(">qq", raw, 0)
    want_crc &= 0xFFFFFFFF
    if raw[16:21] != b"\xd1\xff\xd1\xff\x04":
        raise GDiffError("GDIFF magic not found")

    tmp_out = Path(tmp_out)
    tmp_out.parent.mkdir(parents=True, exist_ok=True)
    crc = 0
    total = 0
    pos = 21
    with open(signed_apk, "rb") as src, open(tmp_out, "wb") as dst:
        while True:
            if pos >= len(raw):
                raise GDiffError("delta stream ended without EOF marker")
            op = raw[pos]
            pos += 1
            if op == 0:
                break
            if op <= 246:
                n = op
                if pos + n > len(raw):
                    raise GDiffError("literal overruns delta")
                chunk = raw[pos:pos + n]
                pos += n
                dst.write(chunk)
                crc = zlib.crc32(chunk, crc)
                total += n
            elif op == 247:
                n, pos = _ld_be(raw, pos, ">H", 2)
                if pos + n > len(raw):
                    raise GDiffError("literal overruns delta")
                chunk = raw[pos:pos + n]
                pos += n
                dst.write(chunk)
                crc = zlib.crc32(chunk, crc)
                total += n
            elif op == 248:
                n, pos = _ld_be(raw, pos, ">i", 4)
                if n < 0 or pos + n > len(raw):
                    raise GDiffError("literal overruns delta")
                chunk = raw[pos:pos + n]
                pos += n
                dst.write(chunk)
                crc = zlib.crc32(chunk, crc)
                total += n
            else:
                if op == 249:
                    off, pos = _ld_be(raw, pos, ">H", 2)
                    ln, pos = _ld_be(raw, pos, ">B", 1)
                elif op == 250:
                    off, pos = _ld_be(raw, pos, ">H", 2)
                    ln, pos = _ld_be(raw, pos, ">H", 2)
                elif op == 251:
                    off, pos = _ld_be(raw, pos, ">H", 2)
                    ln, pos = _ld_be(raw, pos, ">i", 4)
                elif op == 252:
                    off, pos = _ld_be(raw, pos, ">I", 4)
                    ln, pos = _ld_be(raw, pos, ">B", 1)
                elif op == 253:
                    off, pos = _ld_be(raw, pos, ">I", 4)
                    ln, pos = _ld_be(raw, pos, ">H", 2)
                elif op == 254:
                    off, pos = _ld_be(raw, pos, ">I", 4)
                    ln, pos = _ld_be(raw, pos, ">i", 4)
                elif op == 255:
                    off, pos = _ld_be(raw, pos, ">q", 8)
                    ln, pos = _ld_be(raw, pos, ">i", 4)
                else:
                    raise GDiffError(f"unknown GDIFF opcode {op}")
                if ln < 0 or off < 0:
                    raise GDiffError("negative copy parameters")
                remaining = ln
                src.seek(off)
                while remaining > 0:
                    take = min(1048576, remaining)
                    chunk = src.read(take)
                    if len(chunk) != take:
                        raise GDiffError("copy reads past end of source APK")
                    dst.write(chunk)
                    crc = zlib.crc32(chunk, crc)
                    remaining -= take
                total += ln
    crc &= 0xFFFFFFFF
    orig_size = Path(original_base).stat().st_size
    equal = total == orig_size and total == want_size and crc == want_crc
    if equal:
        # byte-for-byte comparison against the pristine original
        with open(tmp_out, "rb") as a, open(original_base, "rb") as b:
            while True:
                ba = a.read(1024 * 1024)
                bb = b.read(1024 * 1024)
                if ba != bb:
                    equal = False
                    break
                if not ba:
                    break
    return f"size={total} crc={crc:x} equal={'true' if equal else 'false'}"


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="IdentityCrisis GDIFF delta make/verify")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("source_apk")
    m.add_argument("limit", type=int)
    m.add_argument("target_apk")
    m.add_argument("out")
    v = sub.add_parser("verify")
    v.add_argument("signed_apk")
    v.add_argument("delta")
    v.add_argument("original_base")
    v.add_argument("tmp_out")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "make":
            make_delta(a.source_apk, a.limit, a.target_apk, a.out)
            print(f"wrote {a.out} ({Path(a.out).stat().st_size} bytes)")
        else:
            line = verify_delta(a.signed_apk, a.delta, a.original_base, a.tmp_out)
            print(line)
            return 0 if "equal=true" in line else 1
        return 0
    except Exception as e:
        print(f"ERROR: {e}")
        return 1


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
