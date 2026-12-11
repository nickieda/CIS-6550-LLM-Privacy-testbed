#!/usr/bin/env bash
# Start the chatbot in one configuration.
#   ./run_server.sh [baseline|prompt|architectural] [port]
# Env:
#   LLM_BACKEND=ollama|fallback   (default ollama, auto-falls back if unreachable)
#   OLLAMA_MODEL=llama3
#   TESTBED_ORACLE=1              (enabled here so the attack harness can score)
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv ] && source .venv/bin/activate || true

CONFIG="${1:-baseline}"
PORT="${2:-8000}"

export CHATBOT_CONFIG="$CONFIG"
export TESTBED_ORACLE="${TESTBED_ORACLE:-1}"
export LLM_BACKEND="${LLM_BACKEND:-ollama}"

echo "[*] starting config=$CONFIG on port $PORT (llm=$LLM_BACKEND, oracle=$TESTBED_ORACLE)"
exec uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
