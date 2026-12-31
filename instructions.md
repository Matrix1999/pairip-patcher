# PairIP APKS manager loop — MT Manager + Termux

Workflow for building an installable patched APKS from the pristine input, a
reseam baseline, and app edits made in MT Manager (or an overlay directory).

The finalizer is generic. It treats every `classesN.dex` and asset payload as
opaque bytes; app-specific dex/smali work stays in MT Manager or your overlay.
It handles layout, dex slot allocation, ZIP surgery, IdentityCrisis GDiff
rebinding, zipalign, v2 signing, verification and APKS packaging.

## Files and stages

| Stage | Default path / example | Role |
|---|---|---|
| Original | `target.apks` | Pristine store-signed input. Never edit. IdentityCrisis reconstruction target. |
| Baseline | `target-baseline.apks` | Reseam PairIP-patched output. Template layout, splits, signing key. |
| Edited base | `~/work/base-edited.apk` | `base.apk` extracted from baseline, modified and re-saved in MT Manager. |
| Overlay | `~/work/overlay/` | Directory mirroring APK entry paths (replace or add payloads). |
| Final | `target-final.apks` (default `<stem>-final.<ext>`) | Rebuilt, delta-rebound, signed and verified APKS. |

Files in the project directory:

- `reseam-files/` — fixed identity-crisis bundle, trust key and persistent signing key used by the Termux Reseam CLI.
- `termux-reseam.md` — build/modify/finalize runbook using the Reseam CLI release from <https://github.com/arghya339/reseam/releases>.
- `manual-patching.md` — manual PairIP / IdentityCrisis patching reference.
- `finalize-pairip-apks.py` — this manager-loop finalizer.

For a single-APK target, use `target.apk` and `.apk` filenames throughout; the
same commands and options apply.

### Requirements

Termux/Linux userland with:

- Python 3.9+
- `java` and `javac` (e.g. `pkg install openjdk-21`)
- `zipalign` and `apksigner` in `PATH`
- `unzip` (optional; used in the extraction examples below)

No root, qemu or proot is used by `finalize-pairip-apks.py`.

The delta helper is compiled once with `javac --release 8` and cached in
`<tools>/finalize/`. `universal-patches.jar` is resolved automatically from:
`--jar`, `<tools>/universal-patches.jar`, `<project>/bundle/universal-patches.jar`,
or extracted from `<project>/reseam-files/identity-crisis-patched.reseam` (or a
cached `identity-crisis*.reseam` bundle). The tools directory defaults to
`$XDG_DATA_HOME/reseam-pairip` or `~/.local/share/reseam-pairip`.

Signing defaults to `<tools>/patched.pk8` + `<tools>/patched.der`, falling back
to `<project>/reseam-files/patched.pk8` + `patched.der` (the persistent Reseam
key used for the baseline). Every split and base in the final APKS must keep
this same certificate so updates install over each other. Keep the key files
safe.

## 0. Produce the baseline

Build the baseline with the Termux Reseam CLI from
<https://github.com/arghya339/reseam/releases> and the project's `reseam-files/`
bundle/keys; full setup (binary download, checksum, prerequisites) is in
`termux-reseam.md`. Create a clearly named baseline from the pristine original:

```sh
cd /path/to/project
RESEAM="${RESEAM:-$HOME/bin/reseam}"

RESEAM_JVM_HEAP=512m "$RESEAM" patch target.apks \
  --bundle reseam-files/identity-crisis-patched.reseam \
  --trust "$(cat reseam-files/bundle-signing.pub)" \
  --preset none \
  --enable top.madkarma.patches.universal.pairip.pairipVmIntegrity \
  --key reseam-files/patched.pk8 \
  --cert reseam-files/patched.der \
  --output target-baseline.apks
```

The baseline must be the PairIP-patched build signed with the Reseam key, not
the pristine original and not a final build.

## 1. Extract the baseline base APK

Termux:

```sh
mkdir -p ~/work
cd /path/to/project
unzip -p target-baseline.apks base.apk > ~/work/base.apk
```

MT Manager alternative: open `target-baseline.apks` as an archive, long-press
`base.apk`, extract/copy it to `~/work/base.apk`.

Always start editing from the baseline `base.apk`. Starting from the original
base fails because baseline-rewritten entries and layout are missing.

## 2. Edit in MT Manager

1. Open `~/work/base.apk` in MT Manager.
2. For smali changes: select the target `classesN.dex` → **Dex Editor** → search
   class/method → edit smali → save/confirm → save the APK as
   `~/work/base-edited.apk`.
3. If MT Manager asks to sign the repacked APK, any local/test signature is fine.
   The finalizer ignores and strips JAR signature artifacts and re-signs with the
   reseam key. Do not change the package name or unrelated manifest structure
   unless your edit intentionally requires it.
4. Do not edit or delete `assets/IdentityCrisis` or
   `assets/IdentityCrisis.config.*`; the finalizer regenerates/preserves those
   from the baseline and original automatically.
5. Added dex payloads:
   - **Recommended:** keep new dex files outside the APK (e.g.
     `~/work/helper.dex`) and pass `--add-dex ~/work/helper.dex`.
   - Or add a dex to the APK root named `classesN.dex` (for example
     `classes8.dex`). The finalizer renumbers new root dex files into the next
     contiguous free slot.
   - Do not add a root dex with a plain name such as `helper.dex`; either rename
     it to `classesN.dex` or use `--add-dex`.
6. Other assets/resources may be edited normally in MT Manager. Non-signature
   `META-INF/` metadata (AndroidX `.version`, Kotlin modules, `META-INF/services/*`,
   licenses, etc.) is preserved and may be edited.

Keep all extension DEX files present in the baseline. New dex payloads are
allocated into the next free `classesN.dex` slots after the baseline's existing
root dex files, stored uncompressed, validated for `dex\n` magic and the 64K
method-id limit, and inserted before the IdentityCrisis suffix.

## 3. Preview payload differences

```sh
cd /path/to/project

python3 finalize-pairip-apks.py --diff-only \
  --baseline target-baseline.apks \
  --edited-base ~/work/base-edited.apk
```

Output lists:

- `changed  entry  (old -> new bytes)`
- `added    entry  (bytes, dex -> target_slot)` for new root dex files
- `removed  entry` — unsupported; finalizer fails closed if any baseline entry
  is missing from the edited base.

Ignored differences: JAR signature files (`META-INF/MANIFEST.MF`,
`META-INF/*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `SIG-*`) and
`assets/IdentityCrisis*`. A `removed` entry makes `--diff-only` return exit 1 and
the build refuses it.

## 4. Build the final APKS

```sh
cd /path/to/project

python3 finalize-pairip-apks.py \
  --original target.apks \
  --baseline target-baseline.apks \
  --edited-base ~/work/base-edited.apk \
  -o target-final.apks
```

Omit `-o` to use `<original-stem>-final.<ext>`, e.g. `target-final.apks`.

What the finalizer does:

1. Extracts baseline and original components and validates the baseline layout.
2. Diffs edited base payloads against baseline; ignores JAR signatures and
   IdentityCrisis assets; rejects missing baseline entries and name collisions.
3. Stages a base APK preserving baseline entry order, compression style, and
   non-signature `META-INF/` metadata; inserts new dex/assets before the
   IdentityCrisis suffix.
4. Runs `zipalign -f -P 16 4` and checks alignment.
5. Generates a fresh IdentityCrisis GDiff delta mapping the aligned pre-delta
   base prefix `[0, IC local-header offset)` to the full original base APK.
6. Replaces the last `assets/IdentityCrisis` entry via raw ZIP surgery, keeping
   all bytes before its local header unchanged.
7. Signs base with APK Signature Scheme v2 only using the reseam key and
   `--alignment-preserved true` so signing does not shift the delta-covered
   prefix.
8. Verifies `zipalign -c -P 16 4`, `apksigner verify --min-sdk-version 24` (v2,
   same certificate on all components), and byte-exact IdentityCrisis
   reconstruction of original base and all original split APKs.
9. Packages the final `.apks` container preserving baseline component order
   and stored compression style.

On any failure the finalizer exits non-zero, does not write the output, and
keeps the temporary work directory, printing its path for inspection.

### Overlay mode (scripted edits without MT Manager)

Create a directory whose relative paths match APK entry paths:

```sh
mkdir -p ~/work/overlay/assets ~/work/overlay/META-INF/services
cp ~/work/new-classes2.dex ~/work/overlay/classes2.dex
cp ~/work/payload.bin ~/work/overlay/assets/payload.bin
cp ~/work/service.cfg ~/work/overlay/META-INF/services/my.service
```

Build with overlay plus optional helper dexes:

```sh
python3 finalize-pairip-apks.py \
  --original target.apks \
  --baseline target-baseline.apks \
  --overlay ~/work/overlay \
  --add-dex ~/work/helper.dex \
  -o target-final.apks
```

Overlay rules:

- Path matching an existing baseline entry replaces that entry.
- Path not in baseline is added.
- A root `classesN.dex` is allocated into the next contiguous free dex slot.
- Root non-`classesN.dex` files are rejected; use `--add-dex` instead.
- Reserved and rejected in overlays: any `assets/IdentityCrisis` or
  `assets/IdentityCrisis.config.*`, and any JAR signature artifact
  (`META-INF/MANIFEST.MF`, `META-INF/*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `SIG-*`).
- If both `--edited-base` and `--overlay` are given, edited-base payloads are
  applied first and overlay entries win on the same path.

## 5. Verify only

```sh
cd /path/to/project

python3 finalize-pairip-apks.py \
  --verify-only target-final.apks \
  --original target.apks
```

Checks all components for v2 signature and identical signer certificate,
alignment (`zipalign -c -P 16 4`), base `assets/IdentityCrisis` reconstruction
to the original base byte-for-byte, and each split config delta reconstruction
to its original split byte-for-byte. For a standalone single APK, unmatched
split config delta assets are skipped with a note; the base delta is still
verified. Exit status 0 means the archive is structurally ready to install.

## 6. Install on device

The patched build is signed with the Reseam certificate, not the original store
signing certificate. Android will not update over the store-installed app.
Uninstall the existing app first (this clears its app data) or use a different
package name only if your patch intentionally changes it.

On-device (no adb/root):

1. Copy `target-final.apks` to where MT Manager/SAI can read it.
2. Open it with **SAI (Split APKs Installer)** or MT Manager's APKS installer.
3. Select all splits present in the archive (for example `base.apk` and
   `split_config.*.apk`) and install.
4. Launch the app and test. If an older patched build was installed with the
   same Reseam key, it can update in place because all components share that
   key.
5. For runtime diagnostics, capture logcat around launch; a fresh install with
   cleared app data avoids stale cached state.

With adb (PC or wireless debugging):

```sh
mkdir -p ~/work/final && cd ~/work/final
unzip -o /path/to/project/target-final.apks

adb install-multiple base.apk split_config.*.apk
```

For a single-APK build, install with `adb install base.apk`.

## Options reference

| Option | Purpose |
|---|---|
| `--original PATH` | Pristine input `.apks`/`.apk`; IdentityCrisis target. Required for build and verify-only. |
| `--baseline PATH` | Reseam-patched baseline `.apks`/`.apk`; template layout and splits. Required for build and diff-only. |
| `--edited-base PATH` | Base APK saved by MT Manager; payloads compared to baseline. |
| `--overlay DIR` | Directory tree of replacement/added payloads mirroring APK paths. |
| `--add-dex PATH` | Append a dex payload to the next contiguous root dex slot. Repeatable. |
| `-o, --output PATH` | Output archive. Default: `<original-stem>-final.<ext>`. |
| `-f, --force` | Replace an existing output. Inputs (original/baseline/edited base) are never overwritten. |
| `--diff-only` | Show baseline vs edited-base payload differences and exit. |
| `--verify-only FINAL` | Verify signatures, alignment and IdentityCrisis deltas against `--original`. |
| `--key PATH`, `--cert PATH` | Custom PKCS#8 key + DER certificate; must be supplied together. Defaults to `<tools>/patched.pk8` + `patched.der`, then `<project>/reseam-files/patched.pk8` + `patched.der`. |
| `--tools DIR` | Tools/cache directory (default `$XDG_DATA_HOME/reseam-pairip` or `~/.local/share/reseam-pairip`). |
| `--jar PATH` | Override `universal-patches.jar` containing GDiff/apksig classes. |
| `--work-dir DIR` | Parent directory for temp work files. |
| `--keep-work` | Keep the work directory after a successful build. |
| `-h, --help` | Show usage. |

## Failure modes and fixes

| Symptom | Cause / fix |
|---|---|
| `edited base is missing baseline entries: ...` | Edited the original base instead of baseline, or MT Manager dropped entries. Re-extract `base.apk` from the baseline APKS and redo the edit. |
| `unsupported baseline layout: assets/IdentityCrisis must be the last entry` | Baseline is not a reseam/IdentityCrisis baseline, or its IC suffix was edited/reordered. Regenerate the baseline with the Termux Reseam CLI (`termux-reseam.md`). |
| `unsupported baseline layout: IdentityCrisis.config.* assets but no assets/IdentityCrisis` | Baseline's IC assets were damaged or removed. Regenerate the baseline. |
| `cannot match config delta ... to a split component` | Original APKS is missing or has differently named splits, or you mixed a standalone APK baseline with a split APKS original. Use the matching pristine original. |
| `edited base adds root-level dex 'foo.dex'` | Rename it to `classesN.dex` in the APK or keep it outside and pass `--add-dex`. |
| `not a valid dex file` / `64K limit exceeded` | Invalid or oversized dex payload; rebuild the dex with valid `dex\n` header and ≤65535 method IDs. |
| `output exists: ...` | Choose a new `-o` path or pass `--force`. `--force` still refuses to overwrite original/baseline/edited-base inputs. |
| `signing key not found` / `signing certificate not found` | Keep `reseam-files/patched.pk8` + `patched.der` next to the finalizer, or pass `--key` + `--cert`. |
| `command not found: java/javac/zipalign/apksigner` | Install Termux OpenJDK (`pkg install openjdk-21`) and ensure Android build-tools binaries are in `PATH`. `javac` is only needed when compiling/refreshing the cached delta helper. |
| `could not locate universal-patches.jar` | Keep `reseam-files/identity-crisis-patched.reseam` next to the finalizer, or pass `--jar /path/to/universal-patches.jar`. |
| `apksigner verify failed` / `zipalign check failed` / delta mismatch | Treat as fatal: do not install. The finalizer keeps its work dir path in the error output; inspect the named component/delta and re-run from clean inputs. |
| App still behaves as unpatched after install | Force-stop and clear app data or reinstall the final APKS; confirm all edits actually landed in the edited base (`--diff-only`) and that the app-specific hook path is reached in the app build. |
| Disk space limits | Full APKS builds unpack original/baseline/final; allow ~150–250 MB free. Use `--work-dir` on a larger filesystem and remove old `finalize-pairip-*` directories after failed runs. |

## Notes on the generic boundary

- `finalize-pairip-apks.py` contains no package-name, class-name or app-specific
  patch logic. It only knows ZIP/APK structure, dex magic and the 64K method-id
  header check, IdentityCrisis asset layout/format, and signing.
- PairIP patching itself is done by the Reseam CLI (`termux-reseam.md`); the finalizer only consumes a baseline.
- Every payload edit belongs in MT Manager's saved `base-edited.apk`, in an
  overlay directory, or in `--add-dex` files.
