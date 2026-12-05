#!/usr/bin/env bash
set -euo pipefail

MODE="${1:---staged}"
FILES=""

if [ "$MODE" = "--staged" ]; then
  FILES=$(git diff --cached --name-only --diff-filter=ACMR || true)
elif [ "$MODE" = "--all" ]; then
  FILES=$(git ls-files || true)
else
  echo "Usage: $0 [--staged|--all]" >&2
  exit 2
fi

if [ -z "$FILES" ]; then
  exit 0
fi

BAD=0
while IFS= read -r file; do
  [ -z "$file" ] && continue
  base=$(basename "$file")
  case "$base" in
    .git-credentials|*.credentials|master.key|bootstrap.token|id_rsa|id_ed25519|id_ecdsa)
      echo "BLOCKED sensitive filename: $file" >&2
      BAD=1
      ;;
    .env)
      echo "BLOCKED sensitive filename: $file" >&2
      BAD=1
      ;;
    .env.*)
      if [ "$base" != ".env.example" ]; then
        echo "BLOCKED sensitive filename: $file" >&2
        BAD=1
      fi
      ;;
    *.key|*.pem|*.p12|*.pfx|*.jks|*.sqlite|*.sqlite3|*.db)
      echo "BLOCKED sensitive filename: $file" >&2
      BAD=1
      ;;
  esac
done <<< "$FILES"

exit "$BAD"
