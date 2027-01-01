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
apks2apk.py — convert an already-patched PairIP .apks into a single installable .apk

Usage:
    python3 apks2apk.py <original.apks> <patched.apks> [output.apk]

What it does:
  - extracts the pristine original base APK from <original.apks> (delta target)
  - extracts patched base + config splits from <patched.apks>
  - merges split resources.arsc/res/lib into the patched base, strips split manifest attrs
  - recomputes assets/IdentityCrisis against the pristine original base
  - signs with reseam-files/patched.pk8 + patched.der and verifies:
      * prefix preserved into signed APK
      * zipalign -P 16 4
      * single signer cert
      * GDiffPatcher reconstruction of the original base byte-for-byte
"""

import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from apk_merge import build_single_apk, MergeError

PREFIX = Path(os.environ.get("PREFIX", "/data/user/0/ai.antigem/files/usr"))
TMP_ROOT = Path(os.environ.get("TMPDIR", "/data/user/0/ai.antigem/files/usr/tmp"))
JAVA_HOME = os.environ.get("JAVA_HOME", "/data/user/0/ai.antigem/files/usr/lib/jvm/java-21-openjdk")
if not Path(JAVA_HOME, "bin", "java").exists():
    cands = sorted((PREFIX / "lib" / "jvm").glob("java-21*"))
    if cands:
        JAVA_HOME = str(cands[0])


def find_bin(name, *fallbacks):
    p = shutil.which(name)
    if p:
        return p
    for fb in fallbacks:
        if Path(fb).exists():
            return fb
    return name


APKSIGNER = find_bin("apksigner", str(PREFIX / "bin" / "apksigner"))
ZIPALIGN = find_bin("zipalign", str(PREFIX / "bin" / "zipalign"))


def pick_base_entry(names):
    apks = [n for n in names if n.lower().endswith(".apk")]
    if "base.apk" in apks:
        return "base.apk"
    for n in apks:
        if Path(n).name.lower() in ("base-master.apk", "base.apk"):
            return n
    cands = [n for n in apks if Path(n).name.lower().startswith("base")]
    if cands:
        return sorted(cands, key=lambda x: (len(x), x))[0]
    if len(apks) == 1:
        return apks[0]
    raise ValueError(f"cannot locate base.apk inside container ({names[:8]})")


def extract_container(container, dest):
    """Extract *.apk components; return (base_file, [split_files])."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    base_entry = None
    components = {}
    with zipfile.ZipFile(container) as z:
        names = z.namelist()
        base_entry = pick_base_entry(names)
        for n in names:
            if not n.lower().endswith(".apk"):
                continue
            bn = Path(n).name
            fp = dest / bn
            if bn in components.values():
                raise ValueError(f"duplicate component basename: {bn}")
            with z.open(n) as src, open(fp, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            components[n] = bn
    base_file = dest / components[base_entry]
    splits = [dest / bn for n, bn in components.items() if n != base_entry]
    return base_file, splits


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    original_apks = Path(argv[1])
    patched_apks = Path(argv[2])
    if not original_apks.is_file():
        print(f"original apks not found: {original_apks}", file=sys.stderr)
        return 2
    if not patched_apks.is_file():
        print(f"patched apks not found: {patched_apks}", file=sys.stderr)
        return 2
    if len(argv) >= 4:
        out_apk = Path(argv[3])
    else:
        stem = patched_apks.stem
        out_apk = patched_apks.with_name(f"{stem}-single.apk")

    work_root = Path(TMP_ROOT) / "apks2apk-work"
    if work_root.exists():
        shutil.rmtree(work_root)
    work_root.mkdir(parents=True, exist_ok=True)
    try:
        orig_base, _orig_splits = extract_container(original_apks, work_root / "original")
        patched_base, patched_splits = extract_container(patched_apks, work_root / "patched")
        print(f"original base: {orig_base.name} ({orig_base.stat().st_size} bytes)")
        print(f"patched base: {patched_base.name}; splits: {', '.join(p.name for p in patched_splits) or '(none)'}")
        res = build_single_apk(
            patched_base,
            patched_splits,
            orig_base,
            out_apk,
            work_root / "build",
            java_home=JAVA_HOME,
            delta_tool=ROOT / "deltatool",
            delta_lib=ROOT / "delta-lib",
            apksigner=APKSIGNER,
            zipalign=ZIPALIGN,
            sign_key=ROOT / "reseam-files" / "patched.pk8",
            sign_cert=ROOT / "reseam-files" / "patched.der",
            tmpdir=TMP_ROOT,
            log=lambda s: print(s),
        )
        print(f"output: {out_apk}")
        print(f"size={res['output_size']} md5={res['output_md5']}")
        print(f"signer={res['cert_sha256']}")
        print(f"delta verify: {res['delta_verify']}")
        return 0
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
