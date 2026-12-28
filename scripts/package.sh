#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-/opt/cursor/artifacts/artex-detection-pack-github.zip}"
mkdir -p "$(dirname "$OUT")"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
DEST="$STAGE/artex-detection-pack"
mkdir -p "$DEST"
cd "$ROOT"
tar \
  --exclude='.venv' \
  --exclude='__pycache__' \
  --exclude='.pytest_cache' \
  --exclude='*.pyc' \
  --exclude='data/cache' \
  --exclude='data/state.json' \
  --exclude='data/log_store' \
  --exclude='*.sqlite' \
  --exclude='*.sqlite-wal' \
  --exclude='*.sqlite-shm' \
  --exclude='.env' \
  --exclude='github-token' \
  -cf - \
  README.md LICENSE ATTRIBUTION.md Structure.md VERSIONS.md REPORT.md pyproject.toml .gitignore \
  artex_detect data detections eval tests docs decoys sharing scripts samples \
  | tar -xf - -C "$DEST"
rm -f "$OUT"
(cd "$STAGE" && zip -r "$OUT" artex-detection-pack)
echo "wrote $OUT"
