# Using the Termux Reseam build

Instructions for running the Termux CLI from <https://github.com/arghya339/reseam/releases> with the project's `reseam-files/` bundle, trust key and signing key to build a PairIP baseline for `target.apks`, modify the app, and finalize a working re-signed build.

Tested on Termux aarch64 with `reseam-1.8.2-termux-arm64-v8a` against a 4-component split APKS: baseline built in ~23 s; modified base APK (DEX string edit + added asset) finalized and verified with base + 3 split deltas reconstructing the pristine components byte-for-byte, all components v2-signed with the same certificate.

## 1. Install prerequisites

```sh
pkg update
pkg install -y openjdk-21 python curl unzip apksigner
# zipalign must also be in PATH (install your Termux zipalign package or drop in Android build-tools)
command -v java javac python3 zipalign apksigner
java -version
```

OpenJDK 17+ works; 21 was tested. No qemu/proot needed.

## 2. Download the Termux binary

The Termux builds are Android ELF binaries linked against `/system/bin/linker64`. They run inside Termux only, not on desktop Linux.

Pick the asset matching `uname -m`:

| CPU | Asset (v1.8.2) |
|---|---|
| `aarch64` | `reseam-1.8.2-termux-arm64-v8a` |
| `armv7l` / `armv8l` | `reseam-1.8.2-termux-armeabi-v7a` |
| `x86_64` | `reseam-1.8.2-termux-x86_64` |
| `i686` | `reseam-1.8.2-termux-x86` |

```sh
mkdir -p ~/bin
cd ~/bin
curl -fL -O "https://github.com/arghya339/reseam/releases/download/v1.8.2/reseam-1.8.2-termux-arm64-v8a"
echo "150f03d9953cac68ba5fb8fdaa85a2d661d5acca95cdcdb1dd202e6c05897d11  reseam-1.8.2-termux-arm64-v8a" | sha256sum -c -
chmod 755 reseam-1.8.2-termux-arm64-v8a
ln -sf reseam-1.8.2-termux-arm64-v8a ~/bin/reseam
~/bin/reseam --version     # reseam 1.8.2
```

v1.8.2 SHA-256 for the other assets:

```
26fb0053ba57a44a469cc82d0d9aa6091a400c09245afdebdd8643941947437e  reseam-1.8.2-termux-armeabi-v7a
bdf2d9403e86a69a82bfb16f09dcf5b38dcb6bbff7f8effef0145e86ca751fda  reseam-1.8.2-termux-x86_64
228d327e22e01740ba347cf098db5c80da0df6226e33195c958f871561df8119  reseam-1.8.2-termux-x86
```

To check the newest release and its checksums:

```sh
curl -sL https://api.github.com/repos/arghya339/reseam/releases/latest \
 | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["tag_name"]); [print(a["name"], a["digest"]) for a in d["assets"]]'
```

## 3. Point to the project bundle and keys

Work from the project directory containing `finalize-pairip-apks.py` and `reseam-files/`. The folder provides:

| File | Role |
|---|---|
| `reseam-files/identity-crisis-patched.reseam` | identity-crisis 1.9.0 bundle with the missing-Application hook skip; otherwise stock |
| `reseam-files/bundle-signing.pub` | public key that the fixed bundle is signed with |
| `reseam-files/patched.pk8` + `patched.der` | persistent APK signing key and certificate |

The stock identity-crisis 1.9.0 bundle aborts `identityCrisis` with `Class not found: Landroid/app/Application;` when the manifest Application class is not present in the DEX (for example after `removePairip` rewrites it to `android.app.Application`). The included fixed bundle skips only that `attachBaseContext` hook and is signed with the included trust key. Keep the key pair: it sets the signing certificate for the baseline and all later builds.

```sh
cd /path/to/project
BUNDLE="$PWD/reseam-files/identity-crisis-patched.reseam"
TRUST="$(cat "$PWD/reseam-files/bundle-signing.pub")"
KEY="$PWD/reseam-files/patched.pk8"
CERT="$PWD/reseam-files/patched.der"
RESEAM="$HOME/bin/reseam"
```

The finalizer reads `reseam-files/` automatically for the bundle JAR and signing key when its tools cache has none; `--key`, `--cert` and `--jar` still override.

## 4. Build the PairIP baseline with the Termux CLI

```sh
RESEAM_JVM_HEAP=512m "$RESEAM" patch target.apks \
  --bundle "$BUNDLE" \
  --trust "$TRUST" \
  --preset none \
  --enable top.madkarma.patches.universal.pairip.pairipVmIntegrity \
  --key "$KEY" \
  --cert "$CERT" \
  --output target-baseline.apks
```

- `--preset none --enable ...pairipVmIntegrity` selects the PairIP layer; Reseam pulls `removePairip`, `spoofApkFileAccess` and `identityCrisis` as dependencies.
- `--output *.apks` keeps the split layout; for a single-APK target use `*.apk`.
- Extra options go after the same command: `--dry-run`, `--abi arm64-v8a`, `--ignore-versions`, `--leave-out-failed`, `--trace`.
- Other modes: replace `--enable ...pairipVmIntegrity` with `--enable ...pairip.removePairip` (`remove` mode) or add `--option ...pairip.removePairip.killVM=true` (`kill-vm` mode).

Notes:

- The release page says `Error: failed to load bundle` can appear on Termux. v1.8.2 ran clean with the fixed bundle and matching `--trust`. If it appears, verify the bundle path, that `--trust` is the exact content of `bundle-signing.pub`, and that the binary matches the device ABI.
- v1.8.2 prints `Asn1DecodingException: SubjectPublicKeyInfo is not annotated...` stack traces while checking the original signature; they are non-fatal fallback noise. The run finishes with `patch run finished ... failed=0` and `patched output ready`.

## 5. Verify the baseline

```sh
python3 finalize-pairip-apks.py --verify-only \
  target-baseline.apks \
  --original target.apks
```

Expected: every component verifies as `v2 OK` with one shared certificate, and base + split deltas reconstruct all original components `identical=true`.

## 6. Modify the target app and keep it working

Rule: never edit pristine `target.apks`; it stays the IdentityCrisis delta target and original signer source. Put your edits into the baseline base APK. The finalizer then rebuilds the base delta against the pristine original, keeps the split deltas, realigns, re-signs with the same key, and verifies everything.

Reseam only builds the baseline. Modification + finalization runs entirely in Termux with `java`/`javac`, `zipalign`, `apksigner`; no Reseam binary is invoked.

1. Extract baseline base:

   ```sh
   mkdir -p ~/work
   unzip -p target-baseline.apks base.apk > ~/work/base.apk
   ```

2. Edit `~/work/base.apk` in MT Manager (Dex Editor smali, manifest, resources, assets) and save as `~/work/base-edited.apk`.

   - Keep all baseline entries; do not delete entries.
   - Do not edit/delete `assets/IdentityCrisis`, `assets/IdentityCrisis.config.*`, or `lib/<ABI>/libIdentityCrisis.so`.
   - Keep the extension DEX files added by the baseline. Add new code as root `classesN.dex` or externally via `--add-dex helper.dex` (the finalizer assigns the next free slot; plain `helper.dex` at APK root is rejected).
   - MT Manager may re-sign the edited APK with any test key; the finalizer strips v1 signatures and signs v2 with the persistent Reseam key.
   - Leave splits untouched. Editing split contents requires regenerating that split's delta and the base delta (see `manual-patching.md`).

3. Preview what the finalizer sees:

   ```sh
   python3 finalize-pairip-apks.py --diff-only \
     --baseline target-baseline.apks \
     --edited-base ~/work/base-edited.apk
   ```

4. Build the final modified, working APKS:

   ```sh
   python3 finalize-pairip-apks.py \
     --original target.apks \
     --baseline target-baseline.apks \
     --edited-base ~/work/base-edited.apk \
     -o target-final.apks
   ```

   Single-APK targets use the same commands with `.apk` paths.

5. Verify and install:

   ```sh
   python3 finalize-pairip-apks.py --verify-only \
     target-final.apks --original target.apks
   ```

   Install `target-final.apks` with SAI/MT Manager. Uninstall differently signed builds first; same-key patched builds update in place.

If you only have an already modified APK and no pristine original, do not feed it to Reseam as the original: it becomes its own spoof target and cannot supply the store certificate. Keep the pristine `target.apks` as `--original` and layer edits through the baseline as above. Full patch mechanics are in `manual-patching.md`; the manager loop reference is `instructions.md`.

## 7. Notes and troubleshooting

| Symptom | Fix |
|---|---|
| `cannot execute: required file not found` / wrong ELF | Wrong asset ABI; run inside Termux, not desktop Linux. `uname -m` → download matching `termux-*` asset. |
| `Error: failed to load bundle` | Confirm `--bundle "$BUNDLE"` and `--trust "$TRUST"`; re-copy `reseam-files/` from the project if missing/corrupt. |
| `Class not found: Landroid/app/Application;` | Stock identity-crisis bundle used; pass the project's `reseam-files/identity-crisis-patched.reseam` with its matching `--trust`. |
| Java errors / `JNI` failure | Install `openjdk-21`; check `java -version`; reduce or raise `RESEAM_JVM_HEAP` (e.g. `1g`). |
| Output exists | Pick a new `--output` name or remove the old baseline. |
| Finalizer says missing `universal-patches.jar` | Keep `reseam-files/identity-crisis-patched.reseam` next to `finalize-pairip-apks.py`, or pass `--jar` to extracted `universal-patches.jar`. |
| Finalizer says `signing key not found` / `signing certificate not found` | Keep `reseam-files/patched.pk8` + `patched.der` next to the finalizer, or pass `--key` + `--cert`. |

Reseam CLI subcommands available in the Termux build: `patch`, `perf`, `info`, `install`, `mount`, `unmount`, `bundle`, `release`, `help`. `~/bin/reseam <command> --help` lists options per command.
