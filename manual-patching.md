# Manual IdentityCrisis + PairIP patching

How to patch a PairIP-protected `target.apk` with IdentityCrisis 1.9.0 so a modified, re-signed build still works.

Core rule:

- **`target.apk` = pristine store/vendor-signed original.** Keep it unchanged. IdentityCrisis spoofs its signer and reconstructs its bytes.
- **`target-mod.apk` = your modified, patched, re-signed build.** It contains the PairIP neutralizations, IdentityCrisis hooks/runtime, and a delta that rebuilds pristine `target.apk`.

Placeholders:

| Placeholder | Meaning |
|---|---|
| `target.apk` | Pristine PairIP-protected APK |
| `target-mod.apk` | Final modified, patched, signed build |
| `<PACKAGE>` | Application ID |
| `<ORIG_CERT_B64>` | Base64 of `target.apk` first v2/v3 signer cert (Appendix A) |
| `<ABI>` | App ABI, e.g. `arm64-v8a` |
| `<SPLIT_NAME>` | Split manifest `split` attribute, e.g. `config.arm64_v8a` |
| `<TOOLS>` | Reseam tools dir: `$XDG_DATA_HOME/reseam-pairip` or `~/.local/share/reseam-pairip` |

Source: `identity-crisis/` commit `e725d93` (`v1.9.0`), `apps/universal/{patch,extensions}/...`.

## 1. Patch set

Baseline: `top.madkarma.patches.universal.pairip.pairipVmIntegrity`, defaults.

| Patch | Effect |
|---|---|
| `pairipVmIntegrity` | Keeps PairIP VM running; redirects its raw APK opens to rebuilt pristine APK. `afterFork=true`. |
| `removePairip` | Neutralizes license/paywall/signature checks; removes PairIP manifest entries. `killVM=false`, `spoofInstaller=true`. |
| `spoofApkFileAccess` | Embeds pristine APK as GZip+GDiff delta; adds `libIdentityCrisis.so`. |
| `identityCrisis` | Spoofs package certificate and hooks startup. `processWideChecks=false`. |
| `randomNames` | Off. Renames classes/assets/lib; guide assumes fixed names. |
| `identityCrisisDiagnostics` | Off. Enables `IdentityCrisis` logcat logging. |

Local bundle note: official 1.9.0 aborts when the manifest Application becomes `android.app.Application` and is not in DEX. The fixed bundle (`FIXER_REV=vm-integrity-attach-skip-1`) skips the `attachBaseContext` hook in that case; startup init still uses the early hooks below.

## 2. Resulting base anatomy

| Entry | Change |
|---|---|
| `AndroidManifest.xml` | PairIP components/permission removed; app class restored; `android:appComponentFactory` preserved. |
| App DEX (`classes.dex`, …) | PairIP checks neutralized; IdentityCrisis hooks inserted; PackageManager calls redirected. |
| Extension DEX | Next free `classesN.dex` slots; stored uncompressed, 4-byte aligned. |
| `lib/<ABI>/libIdentityCrisis.so` | Stored uncompressed, 16 KiB aligned (`zipalign -P 16`). |
| `assets/IdentityCrisis.<SPLIT_NAME>` | Split deltas, stored in **base**, before base delta. |
| `assets/IdentityCrisis` | Base delta. **Must be the last entry.** |
| v1 `META-INF` signatures | Removed (`MANIFEST.MF`, `*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `SIG-*`). Keep non-signature `META-INF` metadata. |
| Baseline profiles | Safe to drop or regenerate after DEX edits. |

Single-APK app: only `assets/IdentityCrisis`. Split app: splits keep their original entries; strip v1 signatures and re-sign with the same final v2 key. All components share one signer.

Reseam baseline extras (`app.reseam.runtime.*` DEX, `app.reseam.manager.crashes` / `...reseam.crashes` providers) are engine runtime, not IdentityCrisis Kotlin logic. If using a reseam baseline, keep them.

## 3. Manifest edits

1. If `<application android:name="com.pairip.application.Application">`, replace with its superclass: the app's real Application class if any, else `android.app.Application`.
2. Delete every `activity`, `activity-alias`, `service`, `receiver`, `provider`, `meta-data` whose `android:name` starts with `com.pairip.`.
3. Remove `<uses-permission android:name="com.android.vending.CHECK_LICENSE"/>`.
4. Keep `android:appComponentFactory` (usually `androidx.core.app.CoreComponentFactory`); PairIP boots from its `<clinit>`, where IdentityCrisis places the first native hook.
5. Keep `com.google.android.play.core.common.PlayCoreDialogWrapperActivity`.

## 4. `removePairip` DEX edits

Apply only these; leave VM classes, `libpairipcore.so`, `VMRunner`, `StartupLauncher` operational (`killVM=false`).

| Class | Method | Change |
|---|---|---|
| `com.pairip.licensecheck.LicenseClient` | `checkLicense`, `initializeLicenseCheck`, `connectToLicensingService`, `retryOrThrow`, `lambda$retryOrThrow$0`, `startPaywallActivity`, `startErrorDialogActivity`, `scheduleAppShutdown` | void no-op |
| `com.pairip.licensecheck.LicenseClient` | `performLocalInstallerCheck`, `isIsolated` | always `true` |
| `com.pairip.licensecheck.LicenseClient` | `processResponse` | force first `int` param to `0` |
| `com.pairip.licensecheck.LicenseClient` | `<clinit>` if field `repeatedCheckEnabled` exists | set `false` at entry |
| `com.pairip.licensecheck3.LicenseClientV3` | `onActivityCreate` | void no-op |
| `com.pairip.licensecheck.LicenseContentProvider` | `onCreate` | always `true` |
| `com.pairip.licensecheck.LicenseActivity` | `closeApp`, `exitApp`, `closeAllTasks`, `showPaywallAndCloseApp`, `showErrorDialog`, `logAndShowErrorDialog` | void no-op |
| `com.pairip.SignatureCheck` | `verifyIntegrity` | no-op |
| `com.pairip.SignatureCheck` | `verifySignatureMatches` | always `true` |
| `com.pairip.licensecheck.ResponseValidator`, `com.pairip.licensecheck.LicenseResponseHelper` | `validateResponse` | void → no-op; non-void → `true` |
| `com.pairip.application.Application` | `attachBaseContext` | remove method |
| any `com.pairip.*` | `openPlayStore` | void no-op |

`spoofInstaller=true` also scans app-owned methods (outside `com.pairip.*`) that are `private`, zero-arg, contain string `com.android.vending`, and return `boolean` or `String`. Exactly one match per return type: boolean returns `true`, String returns `"com.android.vending"`. Zero matches: no change. Multiple matches: abort.

Do **not** no-op `VMRunner.<clinit>`, `VMRunner.invoke`, `StartupLauncher.launch|pairip`, or change `isDebuggingEnabled`.

## 5. IdentityCrisis + VM hooks

### 5.1 Certificate

Use pristine `target.apk`'s first v2/v3 signer cert Base64 (`<ORIG_CERT_B64>`), never your final signing cert. Package constant: `<PACKAGE>`.

### 5.2 `CoreComponentFactory.<clinit>` — before first instruction

```smali
const-string v0, "<PACKAGE>"
const-string v1, "<ORIG_CERT_B64>"
const/4 v2, 0x0
invoke-static {v0, v1, v2}, Ltop/madkarma/universal/signature/IdentityCrisis;->initializeNativeFileAccess(Ljava/lang/String;Ljava/lang/String;Z)V
# original body follows (includes StartupLauncher.launch())
```

No arguments are live at `<clinit>` entry. `initializeNativeFileAccess` runs `initializeEarly(..., originalApkFileAccess=true, diagnostics)` with libc import hooks disabled and installs the native APK path table.

### 5.3 `com.pairip.StartupLauncher.launch()` — before original body

```smali
const-string v0, "<PACKAGE>"
const-string v1, "<ORIG_CERT_B64>"
const/4 v2, 0x1     # originalApkFileAccess = true
const/4 v3, 0x0     # diagnostics = false
invoke-static {v0, v1, v2, v3}, Ltop/madkarma/universal/signature/IdentityCrisis;->initializeEarly(Ljava/lang/String;Ljava/lang/String;ZZ)V
# original launch() body
```

### 5.4 `attachBaseContext` — only if Application class is in DEX

- Manifest Application is `android.app.Application` and absent from app DEX: **skip**; rely on 5.2 + 5.3.
- Otherwise hook declared `protected void attachBaseContext(Context)`, else inherited non-final `attachBaseContext`, else add:
  ```smali
  .method protected attachBaseContext(Landroid/content/Context;)V
      .locals 0
      invoke-super {p0, p1}, <SUPERCLASS>;->attachBaseContext(Landroid/content/Context;)V
      return-void
  .end method
  ```
  Prepend (`p0` = this, `p1` = Context):
  ```smali
  const-string vPkg, "<PACKAGE>"
  const-string vCert, "<ORIG_CERT_B64>"
  const/4 vAccess, 0x1
  const/4 vDiag, 0x0
  invoke-static {p1, vPkg, vCert, vAccess, vDiag}, Ltop/madkarma/universal/signature/IdentityCrisis;->initialize(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;ZZ)V
  ```
  Add `invoke-static {p1, vDiag}, Ltop/madkarma/universal/signature/ProcessSigningChecks;->spoofSigningChecksForProcess(Landroid/content/Context;Z)V` first only if `processWideChecks=true` (default false).

### 5.5 VM raw-open redirect

In the `<clinit>` loading `pairipcore` (usually `com.pairip.VMRunner.<clinit>`), after `System.loadLibrary("pairipcore")`:

```smali
const-string v0, "libpairipcore.so"
invoke-static {v0}, Ltop/madkarma/universal/signature/IdentityCrisis;->redirectRawApkOpensAfterFork(Ljava/lang/String;)V
```

- `afterFork=true` (default) avoids interfering with PairIP's ptrace watchdog; redirect arms after the next fork.
- `afterFork=false` would call `redirectRawApkOpens(Ljava/lang/String;)V`.
- No `pairipcore` load: skip.
- `com.pairip.vmencryption.KeyStoreManager.isEncryptionKeyPresent` present: patching aborts (VM key is Play-imported).

### 5.6 PackageManager redirects

Apply in all app DEX, never the extension DEX. Receiver becomes first static arg; `move-result` unchanged.

| Original | Replacement |
|---|---|
| `PackageManager;->hasSigningCertificate(Ljava/lang/String;[BI)Z` | `SignatureChecks;->hasSigningCertificate(Landroid/content/pm/PackageManager;Ljava/lang/String;[BI)Z` |
| `PackageManager;->hasSigningCertificate(I[BI)Z` | `SignatureChecks;->hasSigningCertificateForUid(Landroid/content/pm/PackageManager;I[BI)Z` |
| `PackageManager;->getPackageArchiveInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;` | `SignatureChecks;->getPackageArchiveInfo(Landroid/content/pm/PackageManager;Ljava/lang/String;I)Landroid/content/pm/PackageInfo;` |
| `PackageManager;->getPackageArchiveInfo(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;` | `SignatureChecksApi33;->getPackageArchiveInfoWithFlags(Landroid/content/pm/PackageManager;Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;` |

All helpers are in `Ltop/madkarma/universal/signature/`.

Runtime: `initializeEarly` stores expected signer, wraps `PackageInfo.CREATOR` to report original cert for `<PACKAGE>` (incl. `signingInfo.publicKeys` on Android 15+), then moves spoof to package-manager replies and clears caches. `startApkFileAccess` loads `libIdentityCrisis.so`, rebuilds originals into `code_cache/IdentityCrisis/<crc>-<basename>`, and installs native path redirects.

## 6. Extension DEX + native lib

Reuse DEX payloads from a baseline built with the same bundle/options, in the next free contiguous slots:

- `classes4.dex`: `top.madkarma.universal.signature.*`, `com.nothome.delta.*`, hidden-API bypass.
- `classes5.dex`: Kotlin slice `app.reseam.kotlin.identity_crisis.*`.
- `classes6.dex`: Reseam runtime `app.reseam.runtime.*`.

Rules: root `classesN.dex` only; stored uncompressed; `dex\n` magic, NUL version terminator, `method_ids <= 65535`. Do not collide with existing slots.

Native lib: `lib/<ABI>/libIdentityCrisis.so` from `apps/universal/patch/src/main/resources/lib/<ABI>/`. For `arm64-v8a`: 289,544 bytes, SHA-256 `516b2406b32b0bcaf8eec679995093d43099e364244885c415bb9fbbc3c0cedf`. Use app ABIs; if app has none, add both `arm64-v8a` and `armeabi-v7a`. Store uncompressed, 16 KiB aligned.

## 7. Delta assets

### 7.1 Names

In base APK: `assets/IdentityCrisis` for base; `assets/IdentityCrisis.<SPLIT_NAME>` for each split. Split deltas live in base, not splits. Base entry last; config deltas immediately before it.

### 7.2 Format

Gzip stream. Decompressed:

```
8 bytes big-endian long: original APK length
8 bytes big-endian long: original APK CRC-32 (ZipEntry.getCrc())
N bytes GDIFF (com.nothome.delta.Delta, chunk size 256)
```

Sources:

- **Base:** bytes `[0, IC_local_header_offset)` of final aligned base APK, where offset = local header offset of `assets/IdentityCrisis`. Target = full pristine `target.apk` byte-for-byte.
- **Split:** bytes `[0, central_directory_offset)` of final patched split APK. Target = full pristine original split APK.

Runtime rebuilds into device-protected `codeCacheDir/IdentityCrisis/<entry.crc>-<asset-basename>`, verifies CRC, and redirects installed paths to rebuilt originals.

## 8. Signing + alignment

```sh
zipalign -f -P 16 4 target-mod-raw.apk target-mod-aligned.apk
zipalign -c -P 16 4 target-mod-aligned.apk

apksigner sign \
  --key "$TOOLS/patched.pk8" --cert "$TOOLS/patched.der" \
  --v1-signing-enabled false --v2-signing-enabled true \
  --v3-signing-enabled false --v4-signing-enabled false \
  --alignment-preserved true \
  --out target-mod-signed.apk target-mod-unsigned.apk
```

Mandatory:

- All components v2-signed with the same single certificate.
- `--alignment-preserved true`; default realignment shifts stored-entry padding and breaks the base delta.
- After replacing the IC payload, do not zipalign again.
- Verify with `--min-sdk-version 24`.
- Signing key persists in `$TOOLS/patched.pk8` + `patched.der`; reuse to update in place. Different key requires uninstall first.
- Package split apps as `.apks` preserving component order/compression; replace only `base.apk`.

## 9. Workflow — modify `target.apk` and keep it working

Do not edit pristine `target.apk`; work on copies.

### 9.1 Baseline + finalizer (recommended)

```sh
RESEAM="${RESEAM:-$HOME/bin/reseam}"
"$RESEAM" patch target.apk \
  --bundle reseam-files/identity-crisis-patched.reseam \
  --trust "$(cat reseam-files/bundle-signing.pub)" \
  --preset none \
  --enable top.madkarma.patches.universal.pairip.pairipVmIntegrity \
  --key reseam-files/patched.pk8 --cert reseam-files/patched.der \
  --output target-baseline.apks
unzip -p target-baseline.apks base.apk > base.apk
# edit base.apk in MT Manager: smali, manifest, resources, assets, extra classesN.dex
python3 finalize-pairip-apks.py --diff-only --baseline target-baseline.apks --edited-base base.apk
python3 finalize-pairip-apks.py \
  --original target.apk --baseline target-baseline.apks \
  --edited-base base.apk -o target-mod.apks
```

Keep baseline entries/order and all IC assets/lib/extension DEX. Add new code as `classesN.dex` or via `--add-dex` (finalizer assigns next slot). Single-APK targets use single-APK baseline/output.

Finalizer does: stage edited base preserving entry order/compression/non-signature `META-INF`; insert additions before IC suffix; `zipalign -f -P 16 4`; regenerate base delta from prefix ending at IC local header; raw-replace last IC entry; v2 sign with `--alignment-preserved true`; verify and package.

If any split content changes, regenerate its `assets/IdentityCrisis.<SPLIT_NAME>` delta against final split bytes **and** regenerate the base delta.

### 9.2 Manual steps (no finalizer)

1. Build final base ZIP: preserved baseline order/compression, all edits, split deltas before `assets/IdentityCrisis` last.
2. `zipalign -f -P 16 4`; check with `zipalign -c -P 16 4`.
3. `IC_offset = ZipFile("stage-aligned.apk").getinfo("assets/IdentityCrisis").header_offset`.
4. Generate base delta from `stage-aligned.apk` slice `[0, IC_offset)` to pristine `target.apk`.
5. Raw ZIP surgery: copy `[0, IC_offset)` byte-identical, replace last local entry with delta payload, rebuild central directory/EOCD. Do not re-align.
6. Sign v2 with `--alignment-preserved true`.
7. Package.

### 9.3 Delta helper

```sh
java -cp "$TOOLS/finalize/classes:$TOOLS/finalize/universal-patches.jar" \
  FinalizeDelta make stage-aligned.apk target.apk base-delta.gz <IC_offset>

java -cp "$TOOLS/finalize/classes:$TOOLS/finalize/universal-patches.jar" \
  FinalizeDelta verify target-mod.apk base-delta.gz target.apk
```

Split delta: source = final split APK, target = pristine split, `sourceEnd` = split central directory offset (`ApkUtils.findZipSections(apk).zipCentralDirectoryOffset`).

### 9.4 Already-modified APK only, no pristine copy

Feeding a modified/re-signed APK as input makes it the "original": the delta rebuilds that modified APK and its cert is spoofed. Works only if the app accepts that signer or PairIP checks were the only guard. To satisfy original store-cert checks, always keep pristine `target.apk` as the IdentityCrisis target and layer edits into the patched build.

## 10. Verify

```sh
python3 finalize-pairip-apks.py --verify-only target-mod.apks --original target.apk
apksigner verify --min-sdk-version 24 --verbose --print-certs target-mod.apk
zipalign -c -P 16 4 target-mod.apk
```

Checks: clean extraction, alignment, v2 verify with one cert across components, base + split deltas reconstruct originals byte-for-byte (split check skipped in single-APK mode).

Manual delta check:

```sh
python3 - <<'PY'
import zipfile
z = zipfile.ZipFile("target-mod.apk")
open("/tmp/ic-base.gz", "wb").write(z.read("assets/IdentityCrisis"))
PY
java -cp "$TOOLS/finalize/classes:$TOOLS/finalize/universal-patches.jar" \
  FinalizeDelta verify target-mod.apk /tmp/ic-base.gz target.apk
```

Device: uninstall differently signed install first; install; `adb logcat -s IdentityCrisis` with diagnostics on to see rebuild/redirect/spoof lines.

## 11. Failures

| Symptom | Cause | Fix |
|---|---|---|
| `Class not found: android.app.Application` | Official 1.9.0 hooks manifest app class after `removePairip`; not in DEX. | Fixed bundle or skip 5.4; rely on 5.2/5.3. |
| Original APK signature mismatch | Input merged/re-signed/modified. | Start from pristine store splits; sign only at the end. |
| `assets/IdentityCrisis cannot be rebuilt` / CRC mismatch | Bytes before IC entry changed after delta generation. | Rebuild stage, zipalign, regenerate delta, raw-replace, sign alignment-preserved; clear app data. |
| Split CRC mismatch | Split bytes differ from delta source. | Keep baseline split, or regenerate split + base deltas. |
| `assets/IdentityCrisis must be the last entry` | Entry after IC or non-contiguous suffix. | All non-IC entries first, config deltas, then base delta last. |
| `edited base is missing baseline entries` | Started from pristine base or deleted entries. | Start from baseline base. |
| Startup crash / PairIP watchdog | `afterFork=false` or VM stopped. | Keep `killVM=false`, `afterFork=true`, append after `loadLibrary`. |
| Paywall still shows | `removePairip` edits incomplete or app-level entitlement logic. | Check section 4; app-side paywall is separate from PairIP. |
| Signature check fails | Manifest still uses PairIP wrapper, hook/cert/DEX missing. | Restore app class, add startup hooks, correct cert, include extension DEX/lib; check logcat. |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | Different signing key than installed. | Uninstall first, or reuse existing patched key. |
| `NoClassDefFoundError` | Extension DEX missing/wrong slot or name. | Add `classesN.dex` uncompressed in free slots; disable randomNames or match names. |
| `pairipVmIntegrity` abort on encrypted VM | `KeyStoreManager.isEncryptionKeyPresent` present. | Key is Play-imported; sideloaded build cannot run encrypted VM. |
| zipalign/apksigner error | Wrong flags or v1 signature files. | `zipalign -f -P 16 4`; strip v1 `META-INF`; v2-only + `--alignment-preserved true`. |

## Appendix A — extract first v2 signer cert Base64

Save as `extract-cert.py`; run `python3 extract-cert.py target.apk`. Capture line 3 as `<ORIG_CERT_B64>`; validate `der_len > 0`, Base64 decodes to DER starting `30 82`, `sha256` matches `apksigner verify --print-certs`.

```python
#!/usr/bin/env python3
# Extracts first v2 signer X.509 certificate Base64 from an APK.
import base64, hashlib, struct, sys

data = open(sys.argv[1], "rb").read()
eocd = data.rfind(b"PK\x05\x06")
assert eocd >= 0, "no EOCD"
cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
assert data[cd_off - 16:cd_off] == b"APK Sig Block 42", "no APK Signing Block"
block_size = struct.unpack_from("<Q", data, cd_off - 24)[0]
pos = cd_off - block_size          # first pair, just after leading uint64 size
end = cd_off - 24                  # stop before footer (uint64 size + 16-byte magic)

def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]

while pos < end:
    plen = struct.unpack_from("<Q", data, pos)[0]
    pid = u32(data, pos + 8)
    val = data[pos + 12:pos + 8 + plen]
    if pid == 0x7109871A:  # APK Signature Scheme v2 block
        signers_seq = val[4:4 + u32(val, 0)]
        signer = signers_seq[4:4 + u32(signers_seq, 0)]
        signed_data = signer[4:4 + u32(signer, 0)]
        q = 4 + u32(signed_data, 0)           # skip digests sequence
        certs_seq_len = u32(signed_data, q)
        certs_seq = signed_data[q + 4:q + 4 + certs_seq_len]
        cert = certs_seq[4:4 + u32(certs_seq, 0)]
        print("sha256:", hashlib.sha256(cert).hexdigest())
        print("der_len:", len(cert))
        print(base64.b64encode(cert).decode())
        break
    pos += 8 + plen
else:
    raise SystemExit("v2 signer block not found")
```

v2 pair layout has three nested length prefixes (signers seq, signer blob, signed data). Skipping/adding a level yields `BAEAAAAC...` garbage instead of DER starting `30 82`. If only a v3 block exists, read the first signer with `apksigner`/`apksig`.
