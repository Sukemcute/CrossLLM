#!/usr/bin/env bash
# Compatibility wrapper for the cross-platform paired-control runner.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/scripts/run_patched_controls.py" --repo "$ROOT" "$@"
