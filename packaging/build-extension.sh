#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
python - <<'PY'
from zipfile import ZipFile, ZIP_DEFLATED
from pathlib import Path
root=Path('browser-extension')
with ZipFile('WebAppFuzzer-Chrome-Extension.zip','w',ZIP_DEFLATED) as z:
    for p in root.rglob('*'):
        if p.is_file(): z.write(p, p.relative_to(root))
print('Created WebAppFuzzer-Chrome-Extension.zip')
PY
