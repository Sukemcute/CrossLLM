#!/usr/bin/env bash
# Resume-aware sweep wrapper: skips runs whose JSON already shows detected != null (i.e. completed ok).
set -uo pipefail
TOOL="${TOOL:?TOOL required}"
RUNS="${RUNS:-20}"
BRIDGES="${BRIDGES:-nomad qubit pgala polynetwork wormhole socket ronin harmony multichain orbit fegtoken gempad}"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
PROJECT_ROOT="$(pwd)"
if [[ -f .env ]]; then set -a; source .env; set +a; fi

if [[ "$TOOL" == "gptscan" ]]; then
    export PATH="$HOME/baselines/gptscan/.venv/bin:$PATH"
    export PYTHON="$HOME/baselines/gptscan/.venv/bin/python"
    export GPTSCAN_DIR="$HOME/baselines/gptscan/GPTScan-full"
fi
if [[ "$TOOL" == "ityfuzz" ]]; then
    export ITYFUZZ_BIN="$HOME/baselines/ityfuzz/ityfuzz/target/release/ityfuzz"
fi

t0=$(date +%s)
total=0; ok=0; fail=0; skip=0
echo "=== resume-aware sweep start $(date -u +%Y-%m-%dT%H:%M:%SZ) tool=$TOOL runs=$RUNS ==="
for b in $BRIDGES; do
    for r in $(seq 1 "$RUNS"); do
        total=$((total + 1))
        rstr=$(printf "%03d" "$r")
        out="$PROJECT_ROOT/results/baselines/$TOOL/$b/run_${rstr}.json"
        # Skip if already completed (detected is true|false, not null)
        if [[ -f "$out" ]] && python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get('detected') is not None else 1)" "$out" 2>/dev/null; then
            skip=$((skip + 1)); tag="skip"
        elif bash "$PROJECT_ROOT/scripts/run_baseline.sh" "$TOOL" "$b" "$r" >/dev/null 2>&1; then
            ok=$((ok + 1)); tag="ok"
        else
            fail=$((fail + 1)); tag="FAIL"
        fi
        elapsed=$(( $(date +%s) - t0 ))
        printf "[%6ds] %-12s %s  %s   total=%d ok=%d fail=%d skip=%d
"             "$elapsed" "$b" "$rstr" "$tag" "$total" "$ok" "$fail" "$skip"
    done
done
echo "=== sweep end $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
