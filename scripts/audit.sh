#!/usr/bin/env bash
set -euo pipefail

POLICY="${1:-soc2}"
CANDIDATE="${2:-AbhayCloud#2026!}"

echo "[PassVault CLI] Running unit tests..."
python3 -m unittest discover -s tests -v

echo "[PassVault CLI] Auditing candidate under ${POLICY^^} policy..."
python3 -m engine.passvault audit "$CANDIDATE" --policy "$POLICY"
