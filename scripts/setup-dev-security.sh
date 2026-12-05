#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

chmod +x "$ROOT_DIR"/scripts/*.sh "$ROOT_DIR"/.githooks/*

git config core.hooksPath .githooks
echo "Configured git core.hooksPath=.githooks"

for tool in gitleaks shellcheck; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "WARNING: $tool is not installed in PATH." >&2
  else
    echo "Found $tool: $(command -v "$tool")"
  fi
done

if command -v pre-commit >/dev/null 2>&1 && [ -f "$ROOT_DIR/.pre-commit-config.yaml" ]; then
  echo "pre-commit is available ($(command -v pre-commit))."
fi

echo "Developer security hooks setup complete."
