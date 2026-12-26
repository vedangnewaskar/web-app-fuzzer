#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
python -m pip install -r requirements.txt -r requirements-desktop.txt -r requirements-fl.txt pyinstaller
cd frontend
npm ci
npm run build
cd "$ROOT"
pyinstaller --noconfirm --clean --windowed --name WebAppFuzzer \
  --add-data "frontend/dist:frontend/dist" --add-data "configs:configs" \
  --collect-all aiohttp --collect-all webview --collect-all tensorflow --collect-all sklearn --collect-all numpy desktop/packaged.py
printf '\nBuilt app in dist/WebAppFuzzer. Native DMG/EXE packaging is done by the release workflow on macOS/Windows.\n'
