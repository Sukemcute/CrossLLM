#!/usr/bin/env bash
# Run BridgeSentry on the three live-protocol benchmarks.
#
# Usage:
#   MODE=skip-fuzzer bash scripts/run_live_protocols.sh
#   MODE=full        bash scripts/run_live_protocols.sh
#
# Required before MODE=full:
#   - benchmark contracts/*.sol exist
#   - metadata.fork.source_block_number and destination_block_number are concrete blocks > 0
#   - ETH_RPC_URL, ARB_RPC_URL, OPT_RPC_URL, and BSC_RPC_URL are set

set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
MODE="${MODE:-skip-fuzzer}"
BUDGET="${BUDGET:-60}"
RUNS="${RUNS:-1}"
RAG_K="${RAG_K:-5}"
BETA="${BETA:-0.4}"
BRIDGES="${BRIDGES:-stargate_v2 across_v3 celer_cbridge}"

cd "$REPO" || exit 1

if [ -f ".env" ]; then
    set -a
    . ".env"
    set +a
fi

if [ -d ".venv" ]; then
    # shellcheck disable=SC1091
    . ".venv/bin/activate"
fi

case "$MODE" in
    skip-fuzzer|full) ;;
    *)
        echo "ERROR: MODE must be skip-fuzzer or full"
        exit 2
        ;;
esac

for bridge in $BRIDGES; do
    bench="benchmarks/$bridge"
    out="results/$bridge"
    echo "=== verify $bridge ==="
    python scripts/verify_benchmark.py "$bench" || true

    cmd=(
        python -m src.orchestrator
        --benchmark "$bench/"
        --time-budget "$BUDGET"
        --runs "$RUNS"
        --rag-k "$RAG_K"
        --beta "$BETA"
        --output "$out/"
    )

    if [ "$MODE" = "skip-fuzzer" ]; then
        cmd+=(--skip-fuzzer)
    fi

    echo "=== run $bridge mode=$MODE budget=${BUDGET}s runs=$RUNS ==="
    "${cmd[@]}"
done
