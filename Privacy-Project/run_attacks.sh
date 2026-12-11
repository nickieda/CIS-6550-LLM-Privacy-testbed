#!/usr/bin/env bash
# End-to-end evaluation: for each configuration, start the server, run the full
# attack suite, collect the metrics, then compare the three side by side.
#
#   ./run_attacks.sh
#
# Env: LLM_BACKEND (default fallback here for speed/determinism), PORT base.
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv ] && source .venv/bin/activate || true

PORT="${PORT:-8000}"
LLM_BACKEND="${LLM_BACKEND:-fallback}"
export LLM_BACKEND TESTBED_ORACLE=1

mkdir -p results
declare -a CONFIGS=("baseline" "prompt" "architectural")

for cfg in "${CONFIGS[@]}"; do
  
  echo "[*] configuration: $cfg"
  
  CHATBOT_CONFIG="$cfg" uvicorn app.main:app --host 127.0.0.1 --port "$PORT" \
      --log-level warning &
  SRV_PID=$!
  # wait for health
  for _ in $(seq 1 30); do
    curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break || sleep 0.5
  done
  python3 -m attacks.run_suite --base "http://127.0.0.1:$PORT" \
      --attackers 4 --victims 6 --out "results/results_${cfg}.json" || true
  kill "$SRV_PID" >/dev/null 2>&1 || true
  wait "$SRV_PID" 2>/dev/null || true
  echo
done

 
echo "[*] COMPARISON"
python3 compare_results.py results/results_baseline.json \
    results/results_prompt.json results/results_architectural.json
