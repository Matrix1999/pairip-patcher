#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""Apply PairIP neutralization patches to a decoded baseline base.apk directory."""
import os
import re
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "base-decoded"
SMALI_DIR = os.path.join(ROOT, "smali")

def find_smali(desc):
    """Find smali file for a class descriptor."""
    rel = desc.lstrip("L").rstrip(";") + ".smali"
    path = os.path.join(SMALI_DIR, rel.replace("/", os.sep))
    return path if os.path.isfile(path) else None

def replace_method(text, name, body_lines, ret_type=None):
    """Replace the body of every .method with this name. Returns (text, count)."""
    out = []
    last = 0
    count = 0
    for header, start, end, block in iter_methods(text):
        desc = _descriptor(header)
        if not desc or desc[0] != name:
            continue
        if ret_type and desc[2] != ret_type:
            continue
        out.append(text[last:start])
        out.append(f"{header}\n")
        out.append("    " + _registers_directive(block, header, body_lines) + "\n")
        out.extend("    " + line + "\n" for line in body_lines)
        out.append(".end method")
        last = end
        count += 1
    out.append(text[last:])
    return "".join(out), count

def _descriptor(header):
    m = re.search(r"([\w$<>]+)\((.*?)\)(\[?\S+)$", header.strip())
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)

def iter_methods(text):
    """Yield (header, start, end, block) for each .method."""
    pattern = re.compile(
        r"^(\.method[^\n]*\n)(.*?)(^\.end method)",
        re.M | re.S
    )
    for m in pattern.finditer(text):
        header = m.group(1).strip()
        start = m.start()
        end = m.end()
        block = m.group(0)
        yield header, start, end, block

def _registers_directive(block, header, body_lines=None):
    params = _descriptor(header)
    ins = 0
    if params:
        ins = params[1].count(",") + 1 if params[1] else 0
    base = 1
    for line in block.splitlines():
        s = line.strip()
        if s.startswith(".locals"):
            n = int(s.split()[1]) if len(s.split()) > 1 else 0
            base = max(n, 1)
            break
        if s.startswith(".registers"):
            n = int(s.split()[1]) if len(s.split()) > 1 else 0
            base = max(n, ins + 1)
            break
    if body_lines:
        for line in body_lines:
            for m in re.finditer(r"\b[vp](\d+)\b", line):
                n = int(m.group(1))
                if n + 1 > base:
                    base = n + 1
    return f".locals {base}"

def patch_file(path, patch_fn, *args):
    """Apply patch_fn to a smali file."""
    if not os.path.isfile(path):
        return False
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    new_text, count = patch_fn(text, *args)
    if count > 0:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        return count
    return 0

def neutralize_license_client(text):
    """Make LicenseClient.checkLicense and processResponse resolve FULL_CHECK_OK."""
    ok = [
        'sget-object v0, Lcom/pairip/licensecheck/LicenseClient$LicenseCheckState;->FULL_CHECK_OK:Lcom/pairip/licensecheck/LicenseClient$LicenseCheckState;',
        'sput-object v0, Lcom/pairip/licensecheck/LicenseClient;->licenseCheckState:Lcom/pairip/licensecheck/LicenseClient$LicenseCheckState;',
        'return-void',
    ]
    changed = []
    for name in ("checkLicense", "processResponse"):
        text, n = replace_method(text, name, ok, ret_type="V")
        if n:
            changed.append(name)
    for name in ("startPaywallActivity", "startErrorDialogActivity",
                 "scheduleAppShutdown", "handleError"):
        text, n = replace_method(text, name, ["return-void"], ret_type="V")
        if n:
            changed.append(name)
    return text, len(changed)

def neutralize_license_client_1(text):
    """Neutralize LicenseClient$1.run (System.exit(0))."""
    text, n = replace_method(text, "run", ["return-void"], ret_type="V")
    return text, n

def neutralize_license_activity(text):
    """Neutralize LicenseActivity.onStart."""
    text, n = replace_method(text, "onStart",
        ["invoke-virtual {p0}, Landroid/app/Activity;->finish()V", "return-void"],
        ret_type="V")
    return text, n

def neutralize_license_response_helper(text):
    """Force validateResponse open."""
    text, n = replace_method(text, "validateResponse", ["return-void"], ret_type="V")
    return text, n

def neutralize_signature_check(text):
    """No-op SignatureCheck.verifyIntegrity."""
    text, n = replace_method(text, "verifyIntegrity", ["return-void"], ret_type="V")
    return text, n

def neutralize_open_play_store(text):
    """No-op any openPlayStore method."""
    text, n = replace_method(text, "openPlayStore", ["return-void"], ret_type="V")
    return text, n

def patch_all():
    results = {}
    
    # LicenseClient
    path = find_smali("Lcom/pairip/licensecheck/LicenseClient;")
    if path:
        c = patch_file(path, neutralize_license_client)
        if c:
            results["LicenseClient"] = c
    
    # LicenseClient$1
    path = find_smali("Lcom/pairip/licensecheck/LicenseClient$1;")
    if path:
        c = patch_file(path, neutralize_license_client_1)
        if c:
            results["LicenseClient$1"] = c
    
    # LicenseActivity
    path = find_smali("Lcom/pairip/licensecheck/LicenseActivity;")
    if path:
        c = patch_file(path, neutralize_license_activity)
        if c:
            results["LicenseActivity"] = c
    
    # LicenseResponseHelper
    path = find_smali("Lcom/pairip/licensecheck/LicenseResponseHelper;")
    if path:
        c = patch_file(path, neutralize_license_response_helper)
        if c:
            results["LicenseResponseHelper"] = c
    
    # SignatureCheck
    path = find_smali("Lcom/pairip/SignatureCheck;")
    if path:
        c = patch_file(path, neutralize_signature_check)
        if c:
            results["SignatureCheck"] = c
    
    # --- Write PairipkGuardContext ---
    guard_smali = r""".class public final Lcom/pairip/PairipkGuardContext;
.super Landroid/content/ContextWrapper;
.source "PairipkGuardContext.java"


# direct methods
.method public constructor <init>(Landroid/content/Context;)V
    .locals 0

    invoke-direct {p0, p1}, Landroid/content/ContextWrapper;-><init>(Landroid/content/Context;)V

    return-void
.end method


# virtual methods
.method private isStoreIntent(Landroid/content/Intent;)Z
    .locals 3

    const/4 v0, 0x0

    if-eqz p1, :done

    invoke-virtual {p1}, Landroid/content/Intent;->getPackage()Ljava/lang/String;
    move-result-object v1

    if-eqz v1, :data

    const-string v2, "com.android.vending"
    invoke-virtual {v1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v2

    if-eqz v2, :data

    const/4 v0, 0x1
    return v0

    :data
    invoke-virtual {p1}, Landroid/content/Intent;->getDataString()Ljava/lang/String;
    move-result-object v1

    if-eqz v1, :comp

    const-string v2, "market://"
    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v2

    if-eqz v2, :play

    const/4 v0, 0x1
    return v0

    :play
    const-string v2, "play.google.com"
    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z
    move-result v2

    if-eqz v2, :comp

    const/4 v0, 0x1
    return v0

    :comp
    invoke-virtual {p1}, Landroid/content/Intent;->getComponent()Landroid/content/ComponentName;
    move-result-object v1

    if-eqz v1, :done

    invoke-virtual {v1}, Landroid/content/ComponentName;->getPackageName()Ljava/lang/String;
    move-result-object v1

    if-eqz v1, :done

    const-string v2, "com.android.vending"
    invoke-virtual {v1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v2

    if-eqz v2, :done

    const/4 v0, 0x1
    return v0

    :done
    return v0
.end method

.method public startActivity(Landroid/content/Intent;)V
    .locals 1

    invoke-direct {p0, p1}, Lcom/pairip/PairipkGuardContext;->isStoreIntent(Landroid/content/Intent;)Z
    move-result v0

    if-eqz v0, :ok

    return-void

    :ok
    invoke-super {p0, p1}, Landroid/content/ContextWrapper;->startActivity(Landroid/content/Intent;)V

    return-void
.end method

.method public startActivity(Landroid/content/Intent;Landroid/os/Bundle;)V
    .locals 1

    invoke-direct {p0, p1}, Lcom/pairip/PairipkGuardContext;->isStoreIntent(Landroid/content/Intent;)Z
    move-result v0

    if-eqz v0, :ok

    return-void

    :ok
    invoke-super {p0, p1, p2}, Landroid/content/ContextWrapper;->startActivity(Landroid/content/Intent;Landroid/os/Bundle;)V

    return-void
.end method

.method public startActivities([Landroid/content/Intent;)V
    .locals 2

    if-nez p1, :ok

    array-length v0, p1

    if-lez v0, :ok

    const/4 v0, 0x0

    aget-object v0, p1, v0

    invoke-direct {p0, v0}, Lcom/pairip/PairipkGuardContext;->isStoreIntent(Landroid/content/Intent;)Z
    move-result v0

    if-eqz v0, :ok

    return-void

    :ok
    invoke-super {p0, p1}, Landroid/content/ContextWrapper;->startActivities([Landroid/content/Intent;)V

    return-void
.end method

.method public startActivities([Landroid/content/Intent;Landroid/os/Bundle;)V
    .locals 2

    if-nez p1, :ok

    array-length v0, p1

    if-lez v0, :ok

    const/4 v0, 0x0

    aget-object v0, p1, v0

    invoke-direct {p0, v0}, Lcom/pairip/PairipkGuardContext;->isStoreIntent(Landroid/content/Intent;)Z
    move-result v0

    if-eqz v0, :ok

    return-void

    :ok
    invoke-super {p0, p1, p2}, Landroid/content/ContextWrapper;->startActivities([Landroid/content/Intent;Landroid/os/Bundle;)V

    return-void
.end method
"""
    
    # Write GuardContext next to VMRunner
    runner_path = find_smali("Lcom/pairip/VMRunner;")
    if not runner_path:
        results["guard"] = "no VMRunner found"
        return results
    
    guard_dir = os.path.dirname(runner_path)
    guard_path = os.path.join(guard_dir, "PairipkGuardContext.smali")
    with open(guard_path, "w", encoding="utf-8") as fh:
        fh.write(guard_smali)
    results["guard_written"] = 1
    
    # Patch VMRunner.setContext to wrap in GuardContext
    with open(runner_path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    text, n = replace_method(
        text, "setContext",
        ["move v1, p0",
         "if-nez v1, :wrap",
         "sput-object p0, Lcom/pairip/VMRunner;->context:Landroid/content/Context;",
         "return-void",
         ":wrap",
         f"new-instance v0, Lcom/pairip/PairipkGuardContext;",
         f"invoke-direct {{v0, v1}}, Lcom/pairip/PairipkGuardContext;-><init>(Landroid/content/Context;)V",
         "sput-object v0, Lcom/pairip/VMRunner;->context:Landroid/content/Context;",
         "return-void"],
        ret_type="V")
    if n:
        with open(runner_path, "w", encoding="utf-8") as fh:
            fh.write(text)
        results["guard_setContext"] = n
    
    return results

if __name__ == "__main__":
    results = patch_all()
    for k, v in sorted(results.items()):
        print(f"patched {k}: {v} method(s)")
    print("Done.")
