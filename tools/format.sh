#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "Running Google Java Format..."
mapfile -t FILES < <(git -C "$ROOT" ls-files 'src/**/*.java' 'build/tools/*.java' | sort)
if [[ ${#FILES[@]} -eq 0 ]]; then
  exit 0
fi
(cd "$ROOT" && java -jar "$ROOT/tools/google-java-format-1.15.0-all-deps.jar" -i "${FILES[@]}")
