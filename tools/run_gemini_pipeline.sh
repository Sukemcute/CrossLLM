#!/usr/bin/env bash
# LLM-backend comparison: run Module 1+2 (ATG + invariants + scenarios) with
# Gemini instead of gpt-oss, into a SEPARATE namespace so the oss canonical
# data (benchmarks/<b>/llm_outputs/) is never touched.
#
# Output: benchmarks/<b>/llm_outputs_gemini/{atg,hypotheses,report}.json
#         results/gemini_walltime.log  (per-bridge wall-clock)
#
# Prereq: GEMINI_API_KEY in .env (get one free at https://aistudio.google.com/apikey)
# Usage:  bash tools/run_gemini_pipeline.sh [bridge1 bridge2 ...]   (default: pilot 3)
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"

# Load .env, then force OpenRouter-only by clearing other providers for this run.
set -a; source <(tr -d '\r' < .env); set +a
unset NVIDIA_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY
export OPENROUTER_MODEL="${OPENROUTER_MODEL:-google/gemini-2.5-pro}"
export PYTHONIOENCODING=utf-8

if [ -z "${OPENROUTER_API_KEY:-}" ]; then
  echo "ERROR: OPENROUTER_API_KEY not set in .env. Add: OPENROUTER_API_KEY=sk-or-..."; exit 1
fi
echo "(backend = OpenRouter / $OPENROUTER_MODEL)"

BRIDGES="${*:-nomad fegtoken multichain}"   # default pilot = 3 representative bridges
LOG="$REPO/results/gemini_walltime.log"; : > "$LOG"
echo "=== Gemini pipeline | model=$OPENROUTER_MODEL | bridges: $BRIDGES ==="
for b in $BRIDGES; do
  OUT="$REPO/results/${b}_gemini"
  t0=$(date +%s)
  python -X utf8 -m src.orchestrator --benchmark "benchmarks/$b" \
      --skip-fuzzer --rag-k 3 --output "$OUT/" >/dev/null 2>&1
  rc=$?; dt=$(( $(date +%s) - t0 ))
  if [ $rc -eq 0 ]; then
    mkdir -p "benchmarks/$b/llm_outputs_gemini"
    cp "$OUT"/atg.json "$OUT"/hypotheses.json "$OUT"/report.json \
       "benchmarks/$b/llm_outputs_gemini/" 2>/dev/null
    inv=$(python -X utf8 -c "import json;print(len(json.load(open('benchmarks/$b/llm_outputs_gemini/atg.json',encoding='utf-8')).get('invariants',[])))" 2>/dev/null)
    echo "$b: ${dt}s, ${inv} invariants" | tee -a "$LOG"
  else
    echo "$b: FAILED (exit $rc)" | tee -a "$LOG"
  fi
done
echo "=== done. compare: python tools/score_atg_quality.py llm_outputs_gemini ==="
