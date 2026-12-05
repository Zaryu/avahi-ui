#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

echo "[1/4] Checking tracked files against sensitive filename denylist..."
./scripts/check-sensitive-filenames.sh --all

echo "[2/4] Scanning working tree with gitleaks..."
gitleaks detect --source . --config .gitleaks.toml --redact --verbose --no-git

echo "[3/4] Scanning git history with gitleaks..."
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  gitleaks detect --source . --config .gitleaks.toml --redact --verbose
else
  echo "Skipping git history scan (no commits yet)."
fi

echo "[4/4] Running detect-secrets baseline check..."
DETECT_SECRETS_HOOK=""
if [ -x "$ROOT_DIR/backend/.venv/bin/detect-secrets-hook" ]; then
  DETECT_SECRETS_HOOK="$ROOT_DIR/backend/.venv/bin/detect-secrets-hook"
elif command -v detect-secrets-hook >/dev/null 2>&1; then
  DETECT_SECRETS_HOOK="$(command -v detect-secrets-hook)"
fi

if [ -n "$DETECT_SECRETS_HOOK" ] && [ -f "$ROOT_DIR/.secrets.baseline" ]; then
  mapfile -t TRACKED_FILES < <(git ls-files)
  EXISTING_FILES=()
  for f in "${TRACKED_FILES[@]}"; do
    if [ -f "$f" ]; then
      EXISTING_FILES+=("$f")
    fi
  done
  if [ "${#EXISTING_FILES[@]}" -gt 0 ]; then
    "$DETECT_SECRETS_HOOK" --baseline "$ROOT_DIR/.secrets.baseline" "${EXISTING_FILES[@]}"
  fi
else
  echo "detect-secrets-hook or .secrets.baseline not yet initialized; skipping detect-secrets check."
fi

echo "All secret checks passed."
