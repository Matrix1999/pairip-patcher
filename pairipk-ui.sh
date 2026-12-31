#!/usr/bin/env sh
# Launcher for the PairIPK local web UI (select original APKS -> MT edit base -> patched APKS).
cd "$(dirname "$0")" || exit 1
exec python3 pairipk_ui.py "$@"
