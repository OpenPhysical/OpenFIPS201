#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "Running Google Java Format..."
(
  cd "$ROOT"
  git ls-files -z 'src/**/*.java' 'build/tools/*.java' \
    | xargs -0 java -jar "$ROOT/tools/google-java-format-1.15.0-all-deps.jar" -i
)
