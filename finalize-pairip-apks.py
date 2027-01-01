#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

# Generic post-reseam finalizer for PairIP / IdentityCrisis APKS bundles.
#
#   original  = untouched signed input (target of IdentityCrisis reconstruction)
#   baseline  = reseam-patched output (template layout, splits, signing key)
#   edited    = baseline base.apk after MT Manager / external dex edits
#   final     = baseline + edited payloads + regenerated IdentityCrisis delta + signature
#
# App-specific dex work stays outside this script. It handles ZIP layout,
# classesN.dex allocation, GDiff delta regeneration, zipalign, v2 signing,
# verification and APKS packaging.
#
# Target: Termux aarch64 / Linux, Python 3.9+, java, javac, apksigner, zipalign.

import argparse
import hashlib
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

IC_ASSET = "assets/IdentityCrisis"
IC_CONFIG_PREFIX = "assets/IdentityCrisis.config."
DEFAULT_IC_VERSION = os.environ.get("IC_VERSION") or "1.9.0"
DEX_ROOT_RE = re.compile(r"^classes([0-9]*)\.dex$")
JVM_HEAP = os.environ.get("FINALIZE_JVM_HEAP") or "1g"

USAGE = """\
Usage: finalize-pairip-apks.py [options]

Build the final installable APKS from original + reseam baseline + app edits.

Manager loop (MT Manager):
  finalize-pairip-apks.py --original App.apks --baseline App-baseline.apks \\
      --edited-base base-edited.apk [-o App-final.apks]

Overlay mode:
  finalize-pairip-apks.py --original App.apks --baseline App-baseline.apks \\
      --overlay ./overlay [--add-dex helper.dex ...] [-o App-final.apks]

Diagnostics:
  finalize-pairip-apks.py --diff-only --baseline App-baseline.apks --edited-base base-edited.apk
  finalize-pairip-apks.py --verify-only App-final.apks --original App.apks

Options:
  --original PATH      Pristine input .apks/.apk (target for IdentityCrisis).
  --baseline PATH      Reseam-patched baseline .apks/.apk.
  --edited-base PATH   Base APK saved by MT Manager (payloads compared to baseline).
  --overlay DIR        Directory of payloads mirroring APK paths (replace/add).
  --add-dex PATH       Dex file appended as the next classesN.dex (repeatable).
  --key PATH           Signing key pk8 (default: tools dir/patched.pk8).
  --cert PATH          Signing cert der (default: tools dir/patched.der).
  --tools DIR          Tools cache dir (default: $XDG_DATA_HOME/reseam-pairip).
  --jar PATH           Override universal-patches.jar.
  -o, --output PATH    Output file (default: <original-stem>-final.<ext>).
  -f, --force          Replace an existing output file.
  --keep-work          Keep temporary work directory on success too.
  --work-dir DIR       Parent directory for temporary work files.
  --verify-only FINAL  Verify signatures, alignment and IdentityCrisis deltas.
  --diff-only          Show payload differences between baseline and edited base.
  -h, --help           Show this help.
"""

class FinalizeError(Exception):
    pass


def die(message):
    raise FinalizeError(message)


def say(message):
    print(f"[*] {message}", flush=True)


def warn(message):
    print(f"[!] {message}", file=sys.stderr, flush=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def run_cmd(cmd, env=None):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    except FileNotFoundError:
        die(f"command not found: {cmd[0]}")
    except OSError as exc:
        die(f"failed to run {cmd[0]}: {exc}")


def run_required(cmd, what, env=None):
    res = run_cmd(cmd, env=env)
    if res.returncode != 0:
        out = (res.stdout or "").strip()
        if len(out) > 6000:
            out = out[-6000:]
        die(f"{what} failed (exit {res.returncode})" + (f":\n{out}" if out else ""))
    return res.stdout or ""


def require_tool(name, hint=""):
    path = shutil.which(name)
    if not path:
        die(f"required tool not found: {name}" + (f" ({hint})" if hint else ""))
    return path


def is_ic_asset(name):
    return name == IC_ASSET or name.startswith(IC_CONFIG_PREFIX)


def is_jar_signature(name):
    """True only for v1/JAR signature artifacts directly under META-INF/."""
    prefix = "META-INF/"
    if not name.startswith(prefix):
        return False
    rest = name[len(prefix):]
    if "/" in rest:
        return False  # e.g. META-INF/services/*, META-INF/androidx/*
    upper = rest.upper()
    if upper == "MANIFEST.MF":
        return True
    if upper.startswith("SIG-"):
        return True
    return upper.endswith((".SF", ".RSA", ".DSA", ".EC"))


def is_ignored_edit(name):
    return is_jar_signature(name) or is_ic_asset(name)


def is_root_dex(name):
    return bool(DEX_ROOT_RE.fullmatch(name))


# ----- ZIP / APKS helpers -----

def describe_archive(path):
    if not os.path.isfile(path):
        die(f"file not found: {path}")
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except zipfile.BadZipFile as exc:
        die(f"not a valid ZIP/APK archive: {path} ({exc})")
    if len(set(names)) != len(names):
        die(f"duplicate entry names in {path}")
    if "AndroidManifest.xml" in names:
        return "apk", ["base.apk"]
    if "base.apk" in names:
        comps = [n for n in names if n.endswith(".apk") and not n.endswith("/")]
        if "base.apk" not in comps:
            die(f"{path}: APKS container has no base.apk")
        return "apks", comps
    die(f"{path}: not an APK and not an APKS container")


def extract_archive_components(path, outdir, prefix):
    os.makedirs(outdir, exist_ok=True)
    kind, comps = describe_archive(path)
    if kind == "apk":
        dst = os.path.join(outdir, prefix + "base.apk")
        shutil.copyfile(path, dst)
        return {"base.apk": dst}, kind, ["base.apk"]
    out = {}
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad:
            die(f"corrupt entry '{bad}' in {path}")
        for idx, name in enumerate(comps):
            safe = name.replace("/", "_")
            dst = os.path.join(outdir, f"{prefix}{idx}-{safe}")
            with z.open(name) as src, open(dst, "wb") as f:
                shutil.copyfileobj(src, f, 1 << 20)
            out[name] = dst
    return out, kind, comps


def zip_payload_map(path):
    """name -> (size, sha256, compress_type) for every file entry."""
    if not os.path.isfile(path):
        die(f"file not found: {path}")
    result = {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            if name in result:
                die(f"duplicate entry '{name}' in {path}")
            h = hashlib.sha256()
            size = 0
            with z.open(info) as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    h.update(chunk)
            result[name] = (size, h.hexdigest(), info.compress_type)
    return result


def read_zip_entry(path, name):
    with zipfile.ZipFile(path) as z:
        return z.read(name)


def write_zip_entry(zout, name, data, compress_type, template=None):
    if template is not None:
        dt = template.date_time
        ext = template.external_attr
        iattr = template.internal_attr
        csys = template.create_system
        comment = template.comment
    else:
        dt = (1980, 1, 1, 0, 0, 0)
        ext = 0o100644 << 16
        iattr = 0
        csys = 0
        comment = b""
    zi = zipfile.ZipInfo(name, date_time=dt)
    zi.compress_type = compress_type
    zi.external_attr = ext
    zi.internal_attr = iattr
    zi.create_system = csys
    zi.comment = comment
    zi.extra = b""
    if compress_type == zipfile.ZIP_STORED:
        zout.writestr(zi, data, compress_type=zipfile.ZIP_STORED)
    else:
        zout.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def build_stage(template_path, out_path, replacements, additions):
    with zipfile.ZipFile(template_path) as zin:
        infos = [i for i in zin.infolist() if not i.filename.endswith("/")]
        names = [i.filename for i in infos]
        stage_names = [n for n in names if not is_jar_signature(n)]
        first_ic = len(stage_names)
        for idx, n in enumerate(stage_names):
            if is_ic_asset(n):
                first_ic = idx
                break
        written = 0
        with zipfile.ZipFile(out_path, "w", allowZip64=True) as zout:
            zout.comment = zin.comment

            def write_additions():
                nonlocal written
                for name, data, ctype in additions:
                    write_zip_entry(zout, name, data, ctype)
                    written += 1

            seen = 0
            for info in infos:
                if is_jar_signature(info.filename):
                    continue
                if seen == first_ic:
                    write_additions()
                name = info.filename
                ctype = info.compress_type if info.compress_type in (0, 8) else zipfile.ZIP_DEFLATED
                if name in replacements:
                    data = replacements[name]
                else:
                    data = zin.read(name)
                write_zip_entry(zout, name, data, ctype, template=info)
                written += 1
                seen += 1
            if seen == first_ic:
                write_additions()
    return written


def copy_file_atomic(src, dst):
    out_dir = os.path.dirname(os.path.abspath(dst))
    os.makedirs(out_dir, exist_ok=True)
    tmp = os.path.join(out_dir, f".{os.path.basename(dst)}.tmp.{os.getpid()}")
    try:
        shutil.copyfile(src, tmp)
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def package_output(baseline_path, kind, final_base_path, output):
    if kind == "apk":
        copy_file_atomic(final_base_path, output)
        return
    out_dir = os.path.dirname(os.path.abspath(output))
    os.makedirs(out_dir, exist_ok=True)
    tmp = os.path.join(out_dir, f".{os.path.basename(output)}.tmp.{os.getpid()}")
    try:
        with zipfile.ZipFile(baseline_path) as zin, zipfile.ZipFile(tmp, "w", allowZip64=True) as zout:
            zout.comment = zin.comment
            for info in zin.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name == "base.apk":
                    data = read_file(final_base_path)
                else:
                    data = zin.read(name)
                ctype = info.compress_type if info.compress_type in (0, 8) else zipfile.ZIP_DEFLATED
                write_zip_entry(zout, name, data, ctype, template=info)
        with zipfile.ZipFile(tmp) as z:
            bad = z.testzip()
            if bad:
                die(f"packaged archive corrupt at '{bad}'")
            h = hashlib.sha256()
            with z.open("base.apk") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != sha256_file(final_base_path):
                die("packaged base.apk does not match final base")
        os.replace(tmp, output)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# ----- Planning / diff -----

def check_ic_layout(names):
    stage_names = [n for n in names if not is_jar_signature(n)]
    ic_indices = [i for i, n in enumerate(stage_names) if is_ic_asset(n)]
    if IC_ASSET not in stage_names:
        if ic_indices:
            die("baseline has IdentityCrisis.config.* assets but no assets/IdentityCrisis")
        return False, len(stage_names)
    idx = stage_names.index(IC_ASSET)
    if idx != len(stage_names) - 1:
        die("unsupported baseline layout: assets/IdentityCrisis must be the last entry")
    first = min(ic_indices)
    if ic_indices != list(range(first, len(stage_names))):
        die("unsupported baseline layout: IdentityCrisis assets must form a contiguous suffix")
    return True, first


def dex_slot(name):
    m = DEX_ROOT_RE.fullmatch(name)
    if not m:
        return None
    return 1 if m.group(1) == "" else int(m.group(1))


def dex_name_for_slot(slot):
    return "classes.dex" if slot == 1 else f"classes{slot}.dex"


def validate_dex(data, label):
    if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        die(f"not a valid dex file: {label}")
    method_ids = struct.unpack_from("<I", data, 88)[0]
    if method_ids > 0xFFFF:
        die(f"dex {label} has {method_ids} method ids (64K limit exceeded)")
    return method_ids


def default_compress_type(name):
    lower = name.lower()
    if lower.endswith((".dex", ".so", ".arsc")):
        return zipfile.ZIP_STORED
    return zipfile.ZIP_DEFLATED


def plan_changes(args, baseline_map):
    replacements = {}
    added_dex_specs = []   # (label, data, forced_stored)
    added_other = []       # (name, data, compress_type)
    changed = set()

    if args.edited_base:
        if not os.path.isfile(args.edited_base):
            die(f"edited base not found: {args.edited_base}")
        edit_map = zip_payload_map(args.edited_base)
        missing = []
        for name, (bsize, bhash, bctype) in baseline_map.items():
            if is_ignored_edit(name):
                continue
            if name not in edit_map:
                missing.append(name)
                continue
            if edit_map[name][1] != bhash:
                replacements[name] = read_zip_entry(args.edited_base, name)
                changed.add(name)
        if missing:
            shown = ", ".join(missing[:12])
            more = f" (+{len(missing) - 12} more)" if len(missing) > 12 else ""
            die(f"edited base is missing baseline entries: {shown}{more}; start from baseline base.apk, not original")
        edited_added_dex = 0
        edited_added_other = 0
        for name, (esize, ehash, ectype) in edit_map.items():
            if is_ignored_edit(name) or name in baseline_map:
                continue
            data = read_zip_entry(args.edited_base, name)
            if is_root_dex(name):
                added_dex_specs.append((f"edited:{name}", data, True))
                edited_added_dex += 1
            elif "/" not in name and name.lower().endswith(".dex"):
                die(f"edited base adds root-level dex '{name}'; name it classesN.dex or use --add-dex")
            else:
                ctype = ectype if ectype in (0, 8) else default_compress_type(name)
                added_other.append((name, data, ctype))
                edited_added_other += 1
        say(f"edited base: {len(changed)} changed, {edited_added_dex} added dex, {edited_added_other} added entries")

    if args.overlay:
        if not os.path.isdir(args.overlay):
            die(f"overlay directory not found: {args.overlay}")
        files = []
        for root, dirs, fnames in os.walk(args.overlay):
            dirs.sort()
            fnames.sort()
            for fn in fnames:
                path = os.path.join(root, fn)
                rel = os.path.relpath(path, args.overlay).replace(os.sep, "/")
                files.append((rel, path))
        files.sort()
        ov_replaced = 0
        ov_added_dex = 0
        ov_added_other = 0
        for rel, path in files:
            if is_jar_signature(rel) or is_ic_asset(rel):
                die(f"overlay entry is reserved and cannot be provided: {rel}")
            data = read_file(path)
            if rel in baseline_map:
                replacements[rel] = data
                changed.add(rel)
                ov_replaced += 1
            elif is_root_dex(rel):
                added_dex_specs.append((f"overlay:{rel}", data, True))
                ov_added_dex += 1
            elif "/" not in rel and rel.lower().endswith(".dex"):
                die(f"overlay root-level dex '{rel}' must be classes.dex/classesN.dex; use --add-dex")
            else:
                added_other.append((rel, data, default_compress_type(rel)))
                ov_added_other += 1
        say(f"overlay: {ov_replaced} replacements, {ov_added_dex} added dex, {ov_added_other} added entries")

    for path in args.add_dex or []:
        if not os.path.isfile(path):
            die(f"dex file not found: {path}")
        added_dex_specs.append((f"add-dex:{path}", read_file(path), True))

    used_slots = set()
    for name in baseline_map:
        slot = dex_slot(name)
        if slot is not None:
            used_slots.add(slot)
    next_slot = (max(used_slots) + 1) if used_slots else 1

    # Keep user-named new dex payloads in slot order when several are supplied.
    def _added_dex_sort_key(item):
        label, _data, _forced = item
        tail = label.rsplit(":", 1)[-1]
        return (dex_slot(os.path.basename(tail)) or 1 << 30, label)

    edited_or_overlay_dex = [s for s in added_dex_specs if not s[0].startswith("add-dex:")]
    explicit_add_dex = [s for s in added_dex_specs if s[0].startswith("add-dex:")]
    added_dex_specs = sorted(edited_or_overlay_dex, key=_added_dex_sort_key) + explicit_add_dex

    additions = []
    assigned = set()
    for label, data, _forced in added_dex_specs:
        methods = validate_dex(data, label)
        target = dex_name_for_slot(next_slot)
        next_slot += 1
        if target in baseline_map or target in assigned:
            die(f"internal dex slot collision for {target}")
        additions.append((target, data, zipfile.ZIP_STORED))
        assigned.add(target)
        say(f"add dex: {label} -> {target} (method_ids={methods})")

    seen_other = set()
    for name, data, ctype in sorted(added_other, key=lambda item: item[0]):
        if name in baseline_map or name in assigned or name in seen_other:
            die(f"entry name collision: {name}")
        seen_other.add(name)
        additions.append((name, data, ctype))
        say(f"add entry: {name} ({len(data)} bytes)")

    if changed:
        say("replaced entries: " + ", ".join(sorted(changed)[:20]) + (" ..." if len(changed) > 20 else ""))
    return replacements, additions


def do_diff_only(args):
    if not args.baseline:
        die("--diff-only requires --baseline")
    if not args.edited_base:
        die("--diff-only requires --edited-base")
    tmpdir = tempfile.mkdtemp(prefix="finalize-diff-")
    try:
        comps, _kind, _names = extract_archive_components(args.baseline, tmpdir, "baseline-")
        base = zip_payload_map(comps["base.apk"])
        edit = zip_payload_map(args.edited_base)
        changed = []
        removed = []
        added = []
        for name, (bsize, bhash, bctype) in base.items():
            if is_ignored_edit(name):
                continue
            if name not in edit:
                removed.append(name)
            elif edit[name][1] != bhash:
                changed.append((name, bsize, edit[name][0]))
        for name, (esize, ehash, ectype) in edit.items():
            if is_ignored_edit(name):
                continue
            if name not in base:
                added.append((name, esize))
        used_slots = {dex_slot(n) for n in base if dex_slot(n) is not None}
        next_slot = (max(used_slots) + 1) if used_slots else 1
        for name, size in sorted(added, key=lambda x: x[0]):
            if is_root_dex(name):
                target = dex_name_for_slot(next_slot)
                next_slot += 1
                note = f"dex -> {target}"
            else:
                note = "entry"
            print(f"added    {name}  ({size} bytes, {note})")
        for name, old_size, new_size in sorted(changed):
            print(f"changed  {name}  ({old_size} -> {new_size} bytes)")
        for name in sorted(removed):
            print(f"removed  {name}")
        if not changed and not added and not removed:
            print("no payload changes (ignored JAR signature files and IdentityCrisis assets)")
            return 0
        print(f"summary: {len(changed)} changed, {len(added)} added, {len(removed)} removed")
        return 1 if removed else 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ----- ZIP byte-exact last-entry replacement -----

def read_zip_directory(path):
    size = os.path.getsize(path)
    if size < 22:
        die(f"not a zip archive: {path}")
    with open(path, "rb") as f:
        tail_len = min(size, 22 + 65535)
        f.seek(size - tail_len)
        tail = f.read(tail_len)
    search_end = len(tail)
    eocd = None
    while True:
        pos = tail.rfind(b"PK\x05\x06", 0, search_end)
        if pos < 0:
            break
        if pos + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, pos + 20)[0]
            if pos + 22 + comment_len == len(tail):
                eocd = tail[pos:pos + 22 + comment_len]
                break
        search_end = pos
    if eocd is None:
        die(f"EOCD not found in {path}")
    sig, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<IHHHHIIH", eocd, 0
    )
    if disk or cd_disk:
        die("multi-disk ZIP archives are not supported")
    if n_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        die("ZIP64 archives are not supported")
    if cd_offset + cd_size > size:
        die("central directory extends past end of file")
    with open(path, "rb") as f:
        f.seek(cd_offset)
        cd = f.read(cd_size)
    records = []
    p = 0
    for _ in range(n_total):
        if p + 46 > len(cd) or cd[p:p + 4] != b"PK\x01\x02":
            die("bad central directory record")
        vals = struct.unpack_from("<HHHHHHIIIHHHHHII", cd, p + 4)
        (ver_made, ver_need, flags, method, mtime, mdate, crc, csize, usize,
         fnl, exl, cl, dstart, iattr, eattr, loff) = vals
        rec_len = 46 + fnl + exl + cl
        if p + rec_len > len(cd):
            die("truncated central directory record")
        name_bytes = cd[p + 46:p + 46 + fnl]
        try:
            name = name_bytes.decode("utf-8" if flags & 0x800 else "cp437")
        except UnicodeDecodeError:
            die("undecodable entry name in central directory")
        records.append({
            "name": name,
            "name_bytes": name_bytes,
            "flags": flags,
            "method": method,
            "csize": csize,
            "usize": usize,
            "local_offset": loff,
            "record": cd[p:p + rec_len],
        })
        p += rec_len
    if p != len(cd):
        die("unexpected trailing bytes in central directory")
    return records, eocd


def replace_last_zip_entry(aligned_apk, entry_name, new_data, out_apk):
    records, eocd = read_zip_directory(aligned_apk)
    matching = [i for i, r in enumerate(records) if r["name"] == entry_name]
    if len(matching) != 1:
        die(f"expected exactly one '{entry_name}' entry, found {len(matching)}")
    idx = matching[0]
    if idx != len(records) - 1:
        die(f"'{entry_name}' is not the last central-directory entry")
    target = records[idx]
    if target["local_offset"] != max(r["local_offset"] for r in records):
        die(f"'{entry_name}' is not the last local entry")
    with open(aligned_apk, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        off = target["local_offset"]
        if off + 30 > len(mm):
            die("local header out of bounds")
        (sig, ver, flags, method, mtime, mdate, crc, csize, usize,
         fnl, exl) = struct.unpack_from("<IHHHHHIIIHH", mm, off)
        if sig != 0x04034B50:
            die("bad local file header signature")
        local_name = bytes(mm[off + 30:off + 30 + fnl])
        local_extra = bytes(mm[off + 30 + fnl:off + 30 + fnl + exl])
        try:
            local_name_dec = local_name.decode("utf-8" if flags & 0x800 else "cp437")
        except UnicodeDecodeError:
            local_name_dec = None
        if local_name_dec != entry_name and local_name != target["name_bytes"]:
            die("local header name does not match central directory")
        if method not in (0, 8):
            die(f"unsupported compression method {method} on {entry_name}")
        if method == 8:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(new_data) + co.flush()
        else:
            comp = new_data
        new_crc = zlib.crc32(new_data) & 0xFFFFFFFF
        new_flags = flags & ~0x08
        header = struct.pack(
            "<IHHHHHIIIHH", 0x04034B50, ver, new_flags, method, mtime, mdate,
            new_crc, len(comp), len(new_data), len(local_name), len(local_extra)
        )
        local_record = header + local_name + local_extra + comp
        cd_parts = []
        for i, r in enumerate(records):
            if i == idx:
                rec = bytearray(r["record"])
                cflags = struct.unpack_from("<H", rec, 8)[0] & ~0x08
                struct.pack_into("<H", rec, 8, cflags)
                struct.pack_into("<III", rec, 16, new_crc, len(comp), len(new_data))
                cd_parts.append(bytes(rec))
            else:
                cd_parts.append(r["record"])
        new_cd = b"".join(cd_parts)
        new_cd_offset = off + len(local_record)
        new_eocd = bytearray(eocd)
        struct.pack_into("<II", new_eocd, 12, len(new_cd), new_cd_offset)
        with open(out_apk, "wb") as out:
            out.write(mm[:off])
            out.write(local_record)
            out.write(new_cd)
            out.write(new_eocd)
        mm.close()
    with zipfile.ZipFile(out_apk) as z:
        bad = z.testzip()
        if bad:
            die(f"internal error: rewritten APK corrupt at '{bad}'")
        got = z.getinfo(entry_name)
        if got.header_offset != off:
            die("internal error: delta entry offset moved")
        if got.file_size != len(new_data):
            die("internal error: delta entry size mismatch")


# ----- Java delta toolchain -----

JAVA_SOURCE = r'''import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.nothome.delta.Delta;
import com.nothome.delta.GDiffPatcher;
import com.nothome.delta.GDiffWriter;
import com.nothome.delta.RandomAccessFileSeekableSource;
import top.madkarma.patches.universal.signature.SeekableEntries;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.util.zip.CRC32;
import java.util.zip.CheckedOutputStream;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public final class FinalizeDelta {
    private static final int BUFFER = 1 << 20;

    private static void usage() {
        System.err.println("usage:");
        System.err.println("  FinalizeDelta make <source-apk> <target-apk> <out-delta.gz> <source-end-offset>");
        System.err.println("  FinalizeDelta verify <source-apk> <delta.gz> <expected-apk>");
        System.exit(2);
    }

    private static long crc32(File file) throws Exception {
        CRC32 crc = new CRC32();
        byte[] buf = new byte[BUFFER];
        try (InputStream in = new FileInputStream(file)) {
            int n;
            while ((n = in.read(buf)) > 0) crc.update(buf, 0, n);
        }
        return crc.getValue();
    }

    private static int readChunk(InputStream in, byte[] buf) throws Exception {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) break;
            off += n;
        }
        return off;
    }

    private static boolean filesEqual(File a, File b) throws Exception {
        if (a.length() != b.length()) return false;
        try (InputStream ia = new BufferedInputStream(new FileInputStream(a));
             InputStream ib = new BufferedInputStream(new FileInputStream(b))) {
            byte[] ba = new byte[BUFFER];
            byte[] bb = new byte[BUFFER];
            while (true) {
                int na = readChunk(ia, ba);
                int nb = readChunk(ib, bb);
                if (na != nb) return false;
                if (na == 0) return true;
                for (int i = 0; i < na; i++) if (ba[i] != bb[i]) return false;
            }
        }
    }

    private static void make(String[] a) throws Exception {
        if (a.length != 5) usage();
        File source = new File(a[1]);
        File target = new File(a[2]);
        File out = new File(a[3]);
        long endOff = Long.parseLong(a[4]);
        if (endOff < 0 || endOff > source.length()) throw new IllegalArgumentException("invalid source end offset");
        long targetLen = target.length();
        long targetCrc = crc32(target);
        try (RandomAccessFile raf = new RandomAccessFile(source, "r")) {
            DataSource full = DataSources.asDataSource(raf);
            DataSource slice = full.slice(0, endOff);
            SeekableEntries entries = new SeekableEntries(slice);
            try (OutputStream fos = new FileOutputStream(out);
                 DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(new GZIPOutputStream(fos)))) {
                dos.writeLong(targetLen);
                dos.writeLong(targetCrc);
                Delta delta = new Delta();
                delta.setChunkSize(256);
                GDiffWriter writer = new GDiffWriter(dos);
                try (InputStream tin = new BufferedInputStream(new FileInputStream(target))) {
                    delta.compute(entries, tin, writer);
                }
                writer.flush();
                dos.flush();
            }
        }
        System.out.println("make: deltaBytes=" + out.length() + " sourceEnd=" + endOff
                + " targetLen=" + targetLen + " targetCrc=" + targetCrc);
    }

    private static void verify(String[] a) throws Exception {
        if (a.length != 4) usage();
        File source = new File(a[1]);
        File deltaFile = new File(a[2]);
        File expected = new File(a[3]);
        File tmp = File.createTempFile("finalize-ic-verify-", ".apk", expected.getAbsoluteFile().getParentFile());
        try {
            long headerLen;
            long headerCrc;
            CRC32 crc = new CRC32();
            try (DataInputStream in = new DataInputStream(new BufferedInputStream(new GZIPInputStream(new FileInputStream(deltaFile))))) {
                headerLen = in.readLong();
                headerCrc = in.readLong();
                try (RandomAccessFile raf = new RandomAccessFile(source, "r");
                     OutputStream os = new CheckedOutputStream(new BufferedOutputStream(new FileOutputStream(tmp)), crc)) {
                    GDiffPatcher patcher = new GDiffPatcher();
                    patcher.patch(new RandomAccessFileSeekableSource(raf), in, os);
                }
            }
            long actualLen = tmp.length();
            long actualCrc = crc.getValue();
            boolean lenOk = headerLen == actualLen;
            boolean crcOk = headerCrc == actualCrc;
            boolean identical = filesEqual(tmp, expected);
            System.out.println("verify: headerLen=" + headerLen + " actualLen=" + actualLen
                    + " lenOk=" + lenOk + " crcOk=" + crcOk + " identical=" + identical);
            if (!(lenOk && crcOk && identical)) System.exit(1);
        } finally {
            tmp.delete();
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) usage();
        if ("make".equals(args[0])) make(args);
        else if ("verify".equals(args[0])) verify(args);
        else usage();
    }
}
'''

REQUIRED_JAR_CLASSES = (
    "com/nothome/delta/Delta.class",
    "com/nothome/delta/GDiffWriter.class",
    "com/nothome/delta/GDiffPatcher.class",
    "com/nothome/delta/RandomAccessFileSeekableSource.class",
    "top/madkarma/patches/universal/signature/SeekableEntries.class",
    "com/android/apksig/util/DataSource.class",
    "com/android/apksig/util/DataSources.class",
)


class Toolchain:
    def __init__(self, java, classes_dir, jar_path):
        self.java = java
        self.classes_dir = classes_dir
        self.jar_path = jar_path

    @property
    def classpath(self):
        return self.classes_dir + os.pathsep + self.jar_path

    def run(self, what, subargs):
        out = run_required(
            [self.java, f"-Xmx{JVM_HEAP}", "-cp", self.classpath, "FinalizeDelta", *subargs],
            what,
        )
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if lines:
            say(lines[-1])


def jar_has_required(jar_path):
    try:
        with zipfile.ZipFile(jar_path) as z:
            names = set(z.namelist())
    except (OSError, zipfile.BadZipFile):
        return False
    return all(name in names for name in REQUIRED_JAR_CLASSES)


def extract_bundle_jar(bundle_path, dst):
    try:
        with zipfile.ZipFile(bundle_path) as z:
            if "universal-patches.jar" not in z.namelist():
                return False
            tmp = dst + f".part.{os.getpid()}"
            try:
                with z.open("universal-patches.jar") as src, open(tmp, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
                if not jar_has_required(tmp):
                    die(f"universal-patches.jar inside {bundle_path} is missing required classes")
                os.replace(tmp, dst)
            finally:
                if os.path.lexists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
            return True
    except zipfile.BadZipFile:
        return False


def resolve_jar(args, tools, cache_dir):
    if args.jar:
        jar = os.path.abspath(os.path.expanduser(args.jar))
        if not os.path.isfile(jar) or not jar_has_required(jar):
            die(f"--jar is not a usable patches jar: {jar}")
        return jar
    cached = os.path.join(cache_dir, "universal-patches.jar")
    if os.path.isfile(cached) and jar_has_required(cached):
        return cached
    script_dir = os.path.dirname(os.path.abspath(__file__))
    for candidate in (
        os.path.join(tools, "universal-patches.jar"),
        os.path.join(script_dir, "bundle", "universal-patches.jar"),
    ):
        if os.path.isfile(candidate) and jar_has_required(candidate):
            with open(candidate, "rb") as src, open(cached + ".copy", "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            os.replace(cached + ".copy", cached)
            return cached
    bundles = [
        os.path.join(tools, "identity-crisis-patched.reseam"),
        os.path.join(script_dir, "reseam-files", "identity-crisis-patched.reseam"),
        os.path.join(tools, f"identity-crisis-{DEFAULT_IC_VERSION}.reseam"),
        os.path.join(tools, "identity-crisis.reseam"),
        os.path.join(tools, "identity-crisis-1.9.0.reseam"),
    ]
    for bundle in bundles:
        if os.path.isfile(bundle) and extract_bundle_jar(bundle, cached):
            return cached
    die(
        "could not locate universal-patches.jar; keep reseam-files/identity-crisis-patched.reseam "
        "next to the finalizer or pass --jar PATH"
    )


def ensure_toolchain(args, tools):
    java = require_tool("java", "Termux: pkg install openjdk-21")
    cache_dir = os.path.join(tools, "finalize")
    os.makedirs(cache_dir, exist_ok=True)
    jar = resolve_jar(args, tools, cache_dir)
    src_path = os.path.join(cache_dir, "FinalizeDelta.java")
    old = read_file(src_path).decode("utf-8") if os.path.isfile(src_path) else None
    source_changed = old != JAVA_SOURCE
    if source_changed:
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(JAVA_SOURCE)
    classes_dir = os.path.join(cache_dir, "classes")
    os.makedirs(classes_dir, exist_ok=True)
    cls_path = os.path.join(classes_dir, "FinalizeDelta.class")
    if source_changed or not os.path.isfile(cls_path):
        javac = require_tool("javac", "Termux: pkg install openjdk-21")
        res = run_cmd([javac, "--release", "8", "-cp", jar, "-d", classes_dir, src_path])
        if res.returncode != 0:
            out = (res.stdout or "").strip()
            die(f"failed to compile delta helper with javac:\n{out}")
    return Toolchain(java, classes_dir, jar)


# ----- Verification -----

def verify_components(components):
    zipalign = require_tool("zipalign", "install Android build-tools")
    apksigner = require_tool("apksigner", "install Android build-tools")
    digests = set()
    for name in sorted(components):
        path = components[name]
        res = run_cmd([zipalign, "-c", "-P", "16", "4", path])
        if res.returncode != 0:
            out = (res.stdout or "").strip()
            die(f"zipalign check failed for {name}:\n{out}")
        res = run_cmd([apksigner, "verify", "--min-sdk-version", "24", "-v", "--print-certs", path])
        out = res.stdout or ""
        if res.returncode != 0:
            die(f"apksigner verify failed for {name}:\n{out.strip()}")
        if "Verified using v2 scheme (APK Signature Scheme v2): true" not in out:
            die(f"{name}: not verified with APK Signature Scheme v2")
        found = {d.lower() for d in re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", out)}
        if not found:
            die(f"{name}: could not read signer certificate digest")
        if len(found) > 1:
            die(f"{name}: multiple signer certificates found: {sorted(found)}")
        digest = next(iter(found))
        digests.add(digest)
        say(f"verify: {name}: v2 OK, cert SHA-256 {digest[:16]}...")
    if len(digests) != 1:
        die("APK components are signed with different certificates: " + ", ".join(sorted(digests)))
    return next(iter(digests))


def match_split(token, component_names):
    names = [n for n in component_names if n != "base.apk"]
    exact = f"split_config.{token}.apk"
    if exact in names:
        return exact
    hits = []
    for name in names:
        stem = name[:-4] if name.lower().endswith(".apk") else name
        parts = stem.split(".")
        if token == stem or token in parts or stem.endswith("." + token):
            hits.append(name)
    if len(hits) == 1:
        return hits[0]
    if len(hits) > 1:
        die(f"config delta token '{token}' matches several splits: {', '.join(sorted(hits))}")
    return None


def verify_all_deltas(base_apk, final_components, original_components, workdir, tc):
    with zipfile.ZipFile(base_apk) as zb:
        names = set(zb.namelist())
        if IC_ASSET in names:
            delta_path = os.path.join(workdir, "verify-base-delta.gz")
            with open(delta_path, "wb") as f:
                f.write(zb.read(IC_ASSET))
            tc.run("base IdentityCrisis delta verification", [
                "verify", final_components["base.apk"], delta_path,
                original_components["base.apk"],
            ])
            say("verify: assets/IdentityCrisis reconstructs original base byte-for-byte")
        else:
            say("verify: no assets/IdentityCrisis in base (base delta skipped)")
        configs = sorted(n for n in names if n.startswith(IC_CONFIG_PREFIX))
        has_splits = any(n != "base.apk" for n in final_components)
        if configs and not has_splits:
            say(f"verify: single-APK archive, skipping {len(configs)} split config delta checks")
            return
        for idx, asset in enumerate(configs):
            token = asset[len(IC_CONFIG_PREFIX):]
            split_name = match_split(token, final_components.keys())
            if not split_name:
                die(f"cannot match config delta {asset} to a split component")
            if split_name not in original_components:
                die(f"original archive has no component '{split_name}' for {asset}")
            delta_path = os.path.join(workdir, f"verify-split-delta-{idx}.gz")
            with open(delta_path, "wb") as f:
                f.write(zb.read(asset))
            tc.run(f"{asset} verification", [
                "verify", final_components[split_name], delta_path,
                original_components[split_name],
            ])
            say(f"verify: {asset} reconstructs original {split_name} byte-for-byte")


# ----- Build pipeline -----

_CURRENT_WORK = None


def resolve_tools(args):
    if args.tools:
        return os.path.abspath(os.path.expanduser(args.tools))
    xdg = os.environ.get("XDG_DATA_HOME")
    data_home = xdg if xdg else os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(data_home, "reseam-pairip")


def resolve_key(args, tools):
    if args.key or args.cert:
        if not args.key or not args.cert:
            die("--key and --cert must be given together")
        key = os.path.abspath(os.path.expanduser(args.key))
        cert = os.path.abspath(os.path.expanduser(args.cert))
    else:
        key = os.path.join(tools, "patched.pk8")
        cert = os.path.join(tools, "patched.der")
        if not (os.path.isfile(key) and os.path.isfile(cert)):
            project_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reseam-files")
            fallback_key = os.path.join(project_dir, "patched.pk8")
            fallback_cert = os.path.join(project_dir, "patched.der")
            if os.path.isfile(fallback_key) and os.path.isfile(fallback_cert):
                key, cert = fallback_key, fallback_cert
    if not os.path.isfile(key):
        die(f"signing key not found: {key} (keep reseam-files/patched.pk8 next to the finalizer or pass --key/--cert)")
    if not os.path.isfile(cert):
        die(f"signing certificate not found: {cert} (keep reseam-files/patched.der next to the finalizer or pass --key/--cert)")
    return key, cert


def resolve_output(args, original):
    if args.output:
        return os.path.abspath(os.path.expanduser(args.output))
    stem, ext = os.path.splitext(os.path.basename(original))
    return os.path.join(os.path.dirname(original), f"{stem}-final{ext}")


def create_work(args):
    global _CURRENT_WORK
    if args.work_dir:
        base_dir = os.path.abspath(os.path.expanduser(args.work_dir))
    else:
        base_dir = os.environ.get("TMPDIR") or tempfile.gettempdir()
    os.makedirs(base_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="finalize-pairip-", dir=base_dir)
    _CURRENT_WORK = work
    return work


def finish_work(work, args):
    global _CURRENT_WORK
    if args.keep_work:
        say(f"work dir kept: {work}")
        _CURRENT_WORK = None
    else:
        shutil.rmtree(work, ignore_errors=True)
        _CURRENT_WORK = None


def assert_prefix_equal(path_a, path_b, length, what):
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        remaining = length
        while remaining > 0:
            n = min(remaining, 1 << 20)
            a = fa.read(n)
            b = fb.read(n)
            if a != b or len(a) != n:
                die(f"internal error: {what} changed bytes before IdentityCrisis entry")
            remaining -= n


def run_zipalign(in_path, out_path, check_only=False):
    zipalign = require_tool("zipalign", "install Android build-tools")
    if check_only:
        cmd = [zipalign, "-c", "-P", "16", "4", in_path]
    else:
        cmd = [zipalign, "-f", "-P", "16", "4", in_path, out_path]
    res = run_cmd(cmd)
    if res.returncode != 0:
        die(f"zipalign failed:\n{(res.stdout or '').strip()}")


def sign_apk(in_path, out_path, key, cert):
    apksigner = require_tool("apksigner", "install Android build-tools")
    res = run_cmd([
        apksigner, "sign",
        "--key", key, "--cert", cert,
        "--v1-signing-enabled", "false",
        "--v2-signing-enabled", "true",
        "--v3-signing-enabled", "false",
        "--v4-signing-enabled", "false",
        # Keep zipalign's byte layout untouched: apksigner's default realignment
        # rewrites stored-entry padding and would shift bytes covered by IdentityCrisis.
        "--alignment-preserved", "true",
        "--out", out_path, in_path,
    ])
    if res.returncode != 0:
        die(f"apksigner sign failed:\n{(res.stdout or '').strip()}")


def do_finalize(args, tools):
    if not args.original:
        die("--original is required")
    if not args.baseline:
        die("--baseline is required")
    if not (args.edited_base or args.overlay or args.add_dex):
        die("nothing to apply: give --edited-base, --overlay or --add-dex")
    original = os.path.abspath(os.path.expanduser(args.original))
    baseline = os.path.abspath(os.path.expanduser(args.baseline))
    if not os.path.isfile(original):
        die(f"original not found: {original}")
    if not os.path.isfile(baseline):
        die(f"baseline not found: {baseline}")
    if original == baseline:
        die("original and baseline must be different files")
    output = resolve_output(args, original)
    inputs = {original, baseline}
    if args.edited_base:
        inputs.add(os.path.abspath(os.path.expanduser(args.edited_base)))
    if output in inputs:
        die(f"output would overwrite an input: {output}")
    if os.path.lexists(output) and not args.force:
        die(f"output exists: {output} (pass --force to replace it)")

    work = create_work(args)
    baseline_components, base_kind, baseline_order = extract_archive_components(
        baseline, os.path.join(work, "baseline"), "baseline-"
    )
    original_components, orig_kind, original_order = extract_archive_components(
        original, os.path.join(work, "original"), "original-"
    )
    if base_kind != orig_kind:
        die("original and baseline archive types differ (APK vs APKS)")
    if set(baseline_components) != set(original_components):
        die("original and baseline component sets differ")
    baseline_base = baseline_components["base.apk"]
    with zipfile.ZipFile(baseline_base) as z:
        baseline_names = [i.filename for i in z.infolist() if not i.filename.endswith("/")]
    has_ic, _first_ic = check_ic_layout(baseline_names)
    baseline_map = zip_payload_map(baseline_base)
    replacements, additions = plan_changes(args, baseline_map)

    if not replacements and not additions:
        say("no payload changes vs baseline; copying baseline to output")
        copy_file_atomic(baseline, output)
        say(f"final: {output}")
        say(f"sha256: {sha256_file(output)}")
        finish_work(work, args)
        return

    require_tool("zipalign", "install Android build-tools")
    require_tool("apksigner", "install Android build-tools")
    key, cert = resolve_key(args, tools)
    tc = ensure_toolchain(args, tools) if has_ic else None

    stage_raw = os.path.join(work, "stage-raw.apk")
    stage_aligned = os.path.join(work, "stage-aligned.apk")
    count = build_stage(baseline_base, stage_raw, replacements, additions)
    say(f"building staged base: {count} entries")
    run_zipalign(stage_raw, stage_aligned)
    run_zipalign(stage_aligned, None, check_only=True)
    try:
        os.remove(stage_raw)
    except OSError:
        pass

    final_unsigned = stage_aligned
    ic_offset = None
    if has_ic:
        with zipfile.ZipFile(stage_aligned) as z:
            ic_offset = z.getinfo(IC_ASSET).header_offset
        delta_path = os.path.join(work, "ic-delta.gz")
        say(f"IdentityCrisis: regenerating base delta (sourceEnd={ic_offset})")
        tc.run("IdentityCrisis delta generation", [
            "make", stage_aligned, original_components["base.apk"], delta_path, str(ic_offset)
        ])
        final_unsigned = os.path.join(work, "final-unsigned.apk")
        replace_last_zip_entry(stage_aligned, IC_ASSET, read_file(delta_path), final_unsigned)
        assert_prefix_equal(stage_aligned, final_unsigned, ic_offset, "delta entry rewrite")
        say(f"IdentityCrisis: injected {os.path.getsize(delta_path)} byte delta")
    else:
        say("baseline has no assets/IdentityCrisis; skipping delta regeneration")

    final_base = os.path.join(work, "final-base.apk")
    say("signing base with v2 ...")
    sign_apk(final_unsigned, final_base, key, cert)
    if has_ic:
        assert_prefix_equal(stage_aligned, final_base, ic_offset, "apksigner")

    final_components = {"base.apk": final_base}
    for name in baseline_components:
        if name != "base.apk":
            final_components[name] = baseline_components[name]

    say("verifying signatures and alignment ...")
    cert_digest = verify_components(final_components)
    if has_ic:
        verify_all_deltas(final_base, final_components, original_components, work, tc)
    else:
        say("verify: no IdentityCrisis assets in final base (delta checks skipped)")

    package_output(baseline, base_kind, final_base, output)
    say(f"final: {output}")
    say(f"sha256: {sha256_file(output)}")
    say(f"signer cert SHA-256: {cert_digest}")
    finish_work(work, args)


def do_verify_only(args, tools):
    final_path = os.path.abspath(os.path.expanduser(args.verify_only))
    original = os.path.abspath(os.path.expanduser(args.original or ""))
    if not os.path.isfile(final_path):
        die(f"final archive not found: {final_path}")
    if not args.original:
        die("--verify-only requires --original")
    if not os.path.isfile(original):
        die(f"original not found: {original}")
    if args.edited_base or args.overlay or args.add_dex or args.output or args.force:
        die("--verify-only cannot be combined with build options")
    work = create_work(args)
    final_components, final_kind, final_names = extract_archive_components(
        final_path, os.path.join(work, "final"), "final-"
    )
    original_components, orig_kind, original_names = extract_archive_components(
        original, os.path.join(work, "original"), "original-"
    )
    if final_kind != orig_kind:
        die("final and original archive types differ (APK vs APKS)")
    if set(final_components) != set(original_components):
        die("final and original component sets differ")
    if final_kind == "apks":
        with zipfile.ZipFile(final_path) as z:
            bad = z.testzip()
            if bad:
                die(f"final archive corrupt at '{bad}'")
    cert_digest = verify_components(final_components)
    base_final = final_components["base.apk"]
    with zipfile.ZipFile(base_final) as zb:
        names = set(zb.namelist())
    has_any_delta = IC_ASSET in names or any(n.startswith(IC_CONFIG_PREFIX) for n in names)
    if has_any_delta:
        tc = ensure_toolchain(args, tools)
        verify_all_deltas(base_final, final_components, original_components, work, tc)
    else:
        say("verify: no IdentityCrisis assets in final base (delta checks skipped)")
    say(f"verification passed: {final_path}")
    say(f"signer cert SHA-256: {cert_digest}")
    finish_work(work, args)


# ----- CLI -----

def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="finalize-pairip-apks.py",
        description="Generic post-reseam finalizer: layout, IdentityCrisis rebind, signing, verification.",
        epilog=USAGE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--original", metavar="PATH")
    parser.add_argument("--baseline", metavar="PATH")
    parser.add_argument("--edited-base", metavar="PATH")
    parser.add_argument("--overlay", metavar="DIR")
    parser.add_argument("--add-dex", action="append", default=[], metavar="PATH")
    parser.add_argument("--key", metavar="PATH")
    parser.add_argument("--cert", metavar="PATH")
    parser.add_argument("--tools", metavar="DIR")
    parser.add_argument("--jar", metavar="PATH")
    parser.add_argument("-o", "--output", metavar="PATH")
    parser.add_argument("-f", "--force", action="store_true")
    parser.add_argument("--keep-work", action="store_true")
    parser.add_argument("--work-dir", metavar="DIR")
    parser.add_argument("--verify-only", metavar="FINAL")
    parser.add_argument("--diff-only", action="store_true")
    return parser.parse_args(argv)


def main():
    args = parse_args(sys.argv[1:])
    tools = resolve_tools(args)
    if args.diff_only:
        if args.verify_only:
            die("--diff-only cannot be combined with --verify-only")
        return do_diff_only(args)
    if args.verify_only:
        do_verify_only(args, tools)
        return 0
    do_finalize(args, tools)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except FinalizeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if _CURRENT_WORK and os.path.isdir(_CURRENT_WORK):
            print(f"work dir kept: {_CURRENT_WORK}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        if _CURRENT_WORK and os.path.isdir(_CURRENT_WORK):
            print(f"work dir kept: {_CURRENT_WORK}", file=sys.stderr)
        sys.exit(130)
