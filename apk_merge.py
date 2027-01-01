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
apk_merge.py — merge split APK components back into a standalone base APK

- merges every split's resources.arsc into the base table (arsc_merge.py)
- copies split res/* and lib/* entries into the base
- strips android:requiredSplitTypes / android:splitTypes from the binary manifest
- drops assets/IdentityCrisis* and META-INF signatures (the caller recomputes the
  IdentityCrisis delta against the final merged layout)
"""

import hashlib
import os
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

from arsc_merge import (
    ArscError,
    parse_string_pool,
    merge_arsc,
)

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

REQUIRED_SPLIT_ATTR_IDS = {0x0101064E, 0x0101064F}
SPLIT_ATTR_NAMES = {"requiredSplitTypes", "splitTypes"}


class MergeError(Exception):
    pass


def _axml_strings(data):
    typ, hs, size = struct.unpack_from("<HHI", data, 0)
    if typ != RES_XML_TYPE:
        raise MergeError("AndroidManifest.xml is not binary XML")
    p = hs
    while p + 8 <= size:
        t, h, s = struct.unpack_from("<HHI", data, p)
        if t == RES_STRING_POOL_TYPE:
            return parse_string_pool(data, p)["strings"], p, s
        p += s
    raise MergeError("binary XML has no string pool")


def strip_manifest_split_attrs(axml):
    """Remove requiredSplitTypes / splitTypes attributes from root <manifest>."""
    strings, sp_off, sp_size = _axml_strings(axml)
    _, root_hs, total = struct.unpack_from("<HHI", axml, 0)

    # resource map (attribute name string index -> resource id)
    resmap = []
    p = root_hs
    while p + 8 <= total:
        t, h, s = struct.unpack_from("<HHI", axml, p)
        if t == RES_XML_RESOURCE_MAP_TYPE:
            n = (s - h) // 4
            resmap = list(struct.unpack_from(f"<{n}I", axml, p + h))
            break
        if t in (RES_XML_START_ELEMENT_TYPE,):
            break
        p += s

    p = root_hs
    removed_total = 0
    patched_manifest = False
    while p + 8 <= total:
        t, h, s = struct.unpack_from("<HHI", axml, p)
        if s < 8 or p + s > total:
            raise MergeError(f"bad binary XML chunk at {p}")
        if t == RES_XML_START_ELEMENT_TYPE and not patched_manifest:
            ext = p + 16  # ResXMLTree_node header = 16 bytes
            name_idx = struct.unpack_from("<I", axml, ext + 4)[0]
            elem_name = strings[name_idx] if name_idx < len(strings) else ""
            if elem_name == "manifest":
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", axml, ext + 8)
                attrs_off = ext + attr_start
                if attr_size != 20:
                    raise MergeError(f"unexpected attribute size {attr_size}")
                keep = []
                removed_positions = set()
                for i in range(attr_count):
                    a = attrs_off + i * 20
                    ans_idx, aname_idx = struct.unpack_from("<II", axml, a)
                    aname = strings[aname_idx] if aname_idx < len(strings) else ""
                    rid = resmap[aname_idx] if aname_idx < len(resmap) else 0
                    if rid in REQUIRED_SPLIT_ATTR_IDS or aname in SPLIT_ATTR_NAMES:
                        removed_positions.add(i + 1)  # 1-based for id/class/style refs
                    else:
                        keep.append(bytes(axml[a:a + 20]))
                if removed_positions:
                    new_attr_count = len(keep)
                    new_chunk = bytearray(axml[p:p + ext - p])
                    # rebuild attrExt
                    ext_bytes = bytearray(axml[ext:attrs_off])
                    struct.pack_into("<H", ext_bytes, 12, new_attr_count)
                    # recompute id/class/style indexes (1-based attribute positions)
                    for field_off in (14, 16, 18):
                        old = struct.unpack_from("<H", ext_bytes, field_off)[0]
                        if old in removed_positions:
                            new_val = 0
                        elif old == 0:
                            new_val = 0
                        else:
                            new_val = old - sum(1 for r in removed_positions if r < old)
                        struct.pack_into("<H", ext_bytes, field_off, new_val)
                    new_chunk += ext_bytes
                    for k in keep:
                        new_chunk += k
                    chunk_size = len(new_chunk)
                    struct.pack_into("<I", new_chunk, 4, chunk_size)
                    removed_bytes = s - chunk_size
                    out = bytearray()
                    out += axml[:p]
                    out += new_chunk
                    out += axml[p + s:]
                    struct.pack_into("<I", out, 4, total - removed_bytes)
                    return bytes(out), removed_bytes
                patched_manifest = True
                return axml, 0
        p += s
    raise MergeError("manifest start element not found")


def is_sig_name(name):
    if not name.startswith("META-INF/"):
        return False
    rest = name[len("META-INF/"):]
    if "/" in rest:
        return False
    up = rest.upper()
    return (
        up == "MANIFEST.MF"
        or up.startswith("SIG-")
        or up.endswith(".SF")
        or up.endswith(".RSA")
        or up.endswith(".DSA")
        or up.endswith(".EC")
    )


def is_ic_asset(name):
    return name == "assets/IdentityCrisis" or name.startswith("assets/IdentityCrisis.")


def _read_zip_map(path):
    z = zipfile.ZipFile(path)
    out = {}
    for info in z.infolist():
        out[info.filename] = info
    return z, out


def _safe_dt(dt):
    return dt if dt[0] >= 1980 else (1980, 1, 1, 0, 0, 0)


def merge_splits_into_base(base_apk, split_apks, out_zip_path, log=None):
    """Write `out_zip_path` = base entries (minus signatures / IdentityCrisis)
    + merged resources.arsc + patched manifest + all split entries (res/*,
    lib/*, assets/* and any other non-manifest payloads).

    Returns stats dict. Caller zipaligns / recomputes delta / signs.
    """
    log = log or (lambda s: None)
    base_apk = Path(base_apk)
    split_apks = [Path(p) for p in split_apks]
    base_z, base_map = _read_zip_map(base_apk)
    split_zips = {}
    try:
        try:
            base_arsc = base_z.read("resources.arsc")
        except KeyError:
            raise MergeError("base.apk has no resources.arsc")
        base_manifest = base_z.read("AndroidManifest.xml")

        merged_arsc = base_arsc
        extra_entries = []  # (name, split_path, ZipInfo)
        extra_seen = set()
        stats = {
            "splits_merged": [],
            "res_entries_added": 0,
            "lib_entries_added": 0,
            "asset_entries_added": 0,
            "other_entries_added": 0,
            "manifest_attrs_removed": 0,
            "arsc_stats": [],
            "skipped_existing": [],
        }
        skip_names = {"AndroidManifest.xml", "resources.arsc", "stamp-cert-sha256"}

        for sp_path in split_apks:
            sz, smap = _read_zip_map(sp_path)
            split_zips[sp_path] = sz
            if "resources.arsc" in smap:
                split_arsc = sz.read("resources.arsc")
                merged_arsc, ast = merge_arsc(merged_arsc, split_arsc)
                stats["arsc_stats"].append(ast)
                if ast["collisions"]:
                    log(f"arsc collisions in {sp_path}: {len(ast['collisions'])}")
            for info in sz.infolist():
                n = info.filename
                if not n or n.endswith("/") or n in skip_names:
                    continue
                if n.startswith("META-INF/") or is_ic_asset(n):
                    continue
                if n in base_map or n in extra_seen:
                    stats["skipped_existing"].append(n)
                    continue
                extra_seen.add(n)
                extra_entries.append((n, sp_path, info))
                if n.startswith("res/"):
                    stats["res_entries_added"] += 1
                elif n.startswith("lib/"):
                    stats["lib_entries_added"] += 1
                elif n.startswith("assets/"):
                    stats["asset_entries_added"] += 1
                else:
                    stats["other_entries_added"] += 1
            stats["splits_merged"].append(sp_path.name)

        patched_manifest, removed = strip_manifest_split_attrs(base_manifest)
        stats["manifest_attrs_removed"] = removed // 20
        if not stats["manifest_attrs_removed"]:
            log("warning: no requiredSplitTypes/splitTypes attributes found to strip")

        # build merged unsigned zip
        with zipfile.ZipFile(out_zip_path, "w", allowZip64=True) as zout:
            seen = set()
            for info in base_z.infolist():
                n = info.filename
                if n in seen:
                    continue
                seen.add(n)
                if is_sig_name(n) or is_ic_asset(n):
                    continue
                info_attr = info.external_attr
                if n == "AndroidManifest.xml":
                    data = patched_manifest
                elif n == "resources.arsc":
                    data = merged_arsc
                else:
                    data = base_z.read(info)
                comp = info.compress_type
                if n == "resources.arsc":
                    comp = zipfile.ZIP_STORED
                zi = zipfile.ZipInfo(n, date_time=_safe_dt(info.date_time))
                zi.compress_type = comp
                zi.external_attr = info_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zout.writestr(zi, data)
            for n, sp_path, info in sorted(extra_entries, key=lambda x: x[0]):
                if n in seen:
                    continue
                seen.add(n)
                comp = info.compress_type
                if n == "resources.arsc":
                    comp = zipfile.ZIP_STORED
                zi = zipfile.ZipInfo(n, date_time=_safe_dt(info.date_time))
                zi.compress_type = comp
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                sz = split_zips[sp_path]
                with sz.open(info) as src, zout.open(zi, "w") as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
        stats["merged_arsc_size"] = len(merged_arsc)
        return stats
    finally:
        base_z.close()
        for sz in split_zips.values():
            sz.close()


# ---------------------------------------------------------------------------
# full single-APK build: merge splits -> align -> delta -> sign -> verify
# ---------------------------------------------------------------------------

def _parse_eocd(data):
    idx = data.rfind(b"PK\x05\x06")
    if idx < 0 or idx + 22 > len(data):
        raise MergeError("EOCD not found")
    sig, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<4sHHHHIIH", data, idx
    )
    if disk != 0 or cd_disk != 0:
        raise MergeError("multi-disk zip not supported")
    if cd_offset + cd_size > len(data):
        raise MergeError("central directory out of range")
    return {
        "entries": n_total,
        "cd_size": cd_size,
        "cd_offset": cd_offset,
        "cd_bytes": data[cd_offset:cd_offset + cd_size],
    }


def append_delta_asset(aligned_apk_data, delta_bytes):
    """Append a single deflated assets/IdentityCrisis entry to an aligned APK
    while keeping the original prefix (entries region) byte-identical."""
    eocd = _parse_eocd(aligned_apk_data)
    cd_offset = eocd["cd_offset"]
    prefix = aligned_apk_data[:cd_offset]
    out = bytearray(prefix)
    name = b"assets/IdentityCrisis"
    crc = zlib.crc32(delta_bytes) & 0xFFFFFFFF
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    comp = co.compress(delta_bytes) + co.flush()
    off = len(out)
    dos_time, dos_date = 0, 0x21
    out += struct.pack(
        "<4sHHHHHIIIHH",
        b"PK\x03\x04", 20, 0, 8, dos_time, dos_date,
        crc, len(comp), len(delta_bytes), len(name), 0,
    )
    out += name + comp
    extra_cd = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        b"PK\x01\x02", 0x031E, 20, 0, 8, dos_time, dos_date,
        crc, len(comp), len(delta_bytes), len(name), 0, 0, 0, 0, 0, off,
    )
    extra_cd += name
    cd_bytes = bytes(eocd["cd_bytes"]) + extra_cd
    new_cd_offset = len(out)
    out += cd_bytes
    total_entries = eocd["entries"] + 1
    out += struct.pack(
        "<4sHHHHIIH",
        b"PK\x05\x06", 0, 0, total_entries, total_entries,
        len(cd_bytes), new_cd_offset, 0,
    )
    return bytes(out), prefix


def _run(cmd, env, log=None):
    if log:
        log("$ " + " ".join(str(c) for c in cmd))
    proc = subprocess.run(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    out = proc.stdout or ""
    if log:
        for line in out.splitlines():
            log(line)
    return proc.returncode, out


def _md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def build_single_apk(
    base_apk,
    split_apks,
    pristine_orig_base,
    out_apk,
    work_dir,
    *,
    java_home,
    delta_tool,
    delta_lib,
    apksigner,
    zipalign,
    sign_key,
    sign_cert,
    tmpdir,
    log=None,
    expected_work_dir=None,
    portable=False,
):
    """Merge base + splits into a standalone signed APK with a freshly computed
    IdentityCrisis delta against `pristine_orig_base`, then run every gate.

    Returns result dict. Raises MergeError on any failed gate.
    """
    log = log or (lambda s: None)
    base_apk = Path(base_apk)
    pristine_orig_base = Path(pristine_orig_base)
    out_apk = Path(out_apk)
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home)
    env["TMPDIR"] = str(tmpdir)
    if portable:
        env["PATH"] = str(Path(zipalign).parent) + ":" + env.get("PATH", "")
    else:
        prefix_bin = "/data/user/0/ai.antigem/files/usr/bin:/data/user/0/ai.antigem/files/home/bin"
        env["PATH"] = prefix_bin + ":" + env.get("PATH", "")

    raw_apk = work / "merged-raw.apk"
    stats = merge_splits_into_base(base_apk, split_apks, raw_apk, log=log)
    log(
        f"merged base: +{stats['res_entries_added']} res, +{stats['lib_entries_added']} lib, "
        f"+{stats['asset_entries_added']} assets, +{stats['other_entries_added']} other, "
        f"manifest attrs stripped={stats['manifest_attrs_removed']}, "
        f"arsc={stats['merged_arsc_size']} bytes"
    )

    aligned_apk = work / "merged-aligned.apk"
    rc, out = _run([zipalign, "-f", "-P", "16", "4", raw_apk, aligned_apk], env)
    if rc != 0:
        raise MergeError(f"zipalign merged base failed: {out[-300:]}")

    aligned_data = aligned_apk.read_bytes()
    eocd = _parse_eocd(aligned_data)
    cd_offset = eocd["cd_offset"]

    delta_path = work / "IdentityCrisis.delta"
    if portable:
        from gdiff import make_delta
        try:
            make_delta(aligned_apk, cd_offset, pristine_orig_base, delta_path)
        except Exception as e:
            raise MergeError(f"pdelta make failed: {e}")
    else:
        rc, out = _run(
            [
                Path(java_home) / "bin" / "java", "-cp", f"{delta_tool}:{delta_lib}",
                "DeltaTool", "make", aligned_apk, cd_offset, pristine_orig_base, delta_path,
            ],
            env,
        )
        if rc != 0:
            raise MergeError(f"DeltaTool make failed: {out[-300:]}")
    delta_bytes = delta_path.read_bytes()
    log(f"single delta: {len(delta_bytes)} bytes (source prefix {cd_offset} bytes)")

    unsigned_bytes, prefix = append_delta_asset(aligned_data, delta_bytes)
    unsigned_apk = work / "single-unsigned.apk"
    unsigned_apk.write_bytes(unsigned_bytes)

    out_apk.parent.mkdir(parents=True, exist_ok=True)
    if portable:
        from apksign import sign_apk_file, verify_apk
        try:
            sign_apk_file(unsigned_apk, out_apk, sign_key, sign_cert, min_sdk=28)
        except Exception as e:
            raise MergeError(f"APK signing failed: {e}")
        signed = out_apk.read_bytes()
        if signed[:len(prefix)] != prefix:
            raise MergeError("signed single APK prefix differs from delta source prefix")
        try:
            vres = verify_apk(out_apk)
        except Exception as e:
            raise MergeError(f"signature verification failed: {e}")
        cert_sha = vres["cert_sha256"]
    else:
        rc, out = _run(
            [
                apksigner, "sign",
                "--alignment-preserved", "true",
                "--v1-signing-enabled", "false",
                "--v2-signing-enabled", "true",
                "--v3-signing-enabled", "true",
                "--v4-signing-enabled", "false",
                "--key", sign_key,
                "--cert", sign_cert,
                "--out", out_apk,
                unsigned_apk,
            ],
            env,
        )
        if rc != 0:
            raise MergeError(f"apksigner sign failed: {out[-400:]}")

        signed = out_apk.read_bytes()
        if signed[:len(prefix)] != prefix:
            raise MergeError("signed single APK prefix differs from delta source prefix")

        rc, out = _run([apksigner, "verify", "--print-certs", out_apk], env)
        if rc != 0:
            raise MergeError(f"apksigner verify failed: {out[-300:]}")
        certs = re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)
        if len(set(certs)) != 1:
            raise MergeError(f"single APK has unexpected signer set: {sorted(set(certs))}")
        cert_sha = certs[0]

    rc, out = _run([zipalign, "-c", "-P", "16", "4", out_apk], env)
    if rc != 0:
        raise MergeError(f"zipalign check failed for single APK: {out[-300:]}")

    with zipfile.ZipFile(out_apk) as z:
        if "assets/IdentityCrisis" not in z.namelist():
            raise MergeError("single APK is missing assets/IdentityCrisis")
        asset = z.read("assets/IdentityCrisis")
        bad = z.testzip()
        if bad is not None:
            raise MergeError(f"single APK zip CRC failure at {bad}")

    check_delta = work / "verify.delta"
    rebuilt = work / "rebuilt-original.apk"
    if portable:
        from gdiff import verify_delta
        try:
            line = verify_delta(out_apk, asset, pristine_orig_base, rebuilt)
        except Exception as e:
            raise MergeError(f"single APK delta reconstruction FAILED: {e}")
        if "equal=true" not in line:
            raise MergeError(f"single APK delta reconstruction FAILED: {line}")
    else:
        check_delta.write_bytes(asset)
        rc, out = _run(
            [
                Path(java_home) / "bin" / "java", "-cp", f"{delta_tool}:{delta_lib}",
                "DeltaTool", "verify", out_apk, check_delta, pristine_orig_base, rebuilt,
            ],
            env,
        )
        line = out.strip().splitlines()[-1] if out.strip() else ""
        if rc != 0 or "equal=true" not in out:
            raise MergeError(f"single APK delta reconstruction FAILED: {line}")
    log(f"single APK delta reconstruction: {line}")

    # cleanup temporary verification artifacts
    for p in (check_delta, rebuilt):
        try:
            p.unlink()
        except OSError:
            pass

    return {
        "output_path": str(out_apk),
        "output_size": out_apk.stat().st_size,
        "output_md5": _md5(out_apk),
        "cert_sha256": cert_sha,
        "delta_bytes": len(asset),
        "delta_verify": line,
        "merge_stats": {k: v for k, v in stats.items() if k != "arsc_stats"},
        "arsc_merged": [len(a["collisions"]) == 0 for a in stats["arsc_stats"]],
    }
