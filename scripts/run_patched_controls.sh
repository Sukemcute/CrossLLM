#!/usr/bin/env bash
# Run only generated patched controls.  This script does not classify a
# result as a valid exploit; each output still needs criterion evidence and
# scripts/validate_detection.py.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZER="${FUZZER_BIN:-$ROOT/src/module3_fuzzing/target/release/bridgesentry-fuzzer}"
TIME_BUDGET="${TIME_BUDGET:-60}"
RUNS="${RUNS:-1}"
OUT_ROOT="${OUT_ROOT:-$ROOT/results/patched_controls}"
BRIDGES=(polynetwork nomad socket gempad fegtoken qubit)

[[ -x "$FUZZER" ]] || { echo "missing fuzzer binary: $FUZZER" >&2; exit 2; }
: "${SOURCE_RPC_URL:?SOURCE_RPC_URL is required}"
: "${DEST_RPC_URL:?DEST_RPC_URL is required}"

for bridge in "${BRIDGES[@]}"; do
  benchmark="$ROOT/benchmarks/$bridge"
  pair="$benchmark/patched_pair.json"
  status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["patch_status"])' "$pair")"
  [[ "$status" == "generated_requires_execution" ]] || continue
  run_dir="$OUT_ROOT/$bridge"
  mkdir -p "$run_dir"
  "$FUZZER" \
    --atg "$benchmark/llm_outputs/atg.json" \
    --scenarios "$benchmark/llm_outputs/hypotheses.json" \
    --metadata "$benchmark/metadata.json" \
    --contracts-dir "$benchmark/contracts_patched" \
    --source-rpc "$SOURCE_RPC_URL" --dest-rpc "$DEST_RPC_URL" \
    --budget "$TIME_BUDGET" --runs "$RUNS" \
    --output "$run_dir/fuzzer.json" \
    >"$run_dir/runner.log" 2>&1
done
