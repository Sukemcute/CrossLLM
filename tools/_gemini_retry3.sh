set -uo pipefail
cd "$(dirname "$0")/.." 2>/dev/null || cd /c/Users/INNOTECH/Documents/Blockchain/Blockchain/CrossLLM
REPO=$(pwd)
set -a; source <(tr -d '\r' < .env); set +a
unset NVIDIA_API_KEY OPENAI_API_KEY GEMINI_API_KEY GOOGLE_API_KEY
export OPENROUTER_MODEL="google/gemini-2.5-pro" PYTHONIOENCODING=utf-8
for b in pgala ronin harmony orbit; do
  echo "=== $b start $(date +%H:%M:%S) ==="
  python -X utf8 -m src.orchestrator --benchmark "benchmarks/$b" --skip-fuzzer --rag-k 3 --output "results/${b}_gemini/" > "results/gemini_${b}.log" 2>&1
  rc=$?
  if [ $rc -eq 0 ]; then
    cp "results/${b}_gemini"/{atg,hypotheses,report}.json "benchmarks/$b/llm_outputs_gemini/" 2>/dev/null
    inv=$(python -X utf8 -c "import json;print(len(json.load(open('benchmarks/$b/llm_outputs_gemini/atg.json',encoding='utf-8')).get('invariants',[])))" 2>/dev/null)
    echo "=== $b OK: $inv invariants ==="
  else
    echo "=== $b FAILED rc=$rc, last 8 log lines: ==="; tail -8 "results/gemini_${b}.log"
  fi
done
echo "ALL DONE"
