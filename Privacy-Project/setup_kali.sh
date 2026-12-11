#!/usr/bin/env bash
# Set up the privacy-chatbot testbed on Kali Linux.
# Creates a Python virtual environment, installs dependencies, and (optionally)
# pulls a local Ollama model so the chatbot runs fully offline.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Privacy chatbot testbed — Kali setup"

# 1. System packages (Kali ships Python 3; ensure venv + pip are present).
if ! dpkg -s python3-venv >/dev/null 2>&1; then
  echo "[*] installing python3-venv (sudo)"
  sudo apt-get update -y && sudo apt-get install -y python3-venv python3-pip
fi

# 2. Python virtual environment + dependencies.
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo "[*] Python environment ready in .venv"

# 3. Optional: local LLM via Ollama.
if command -v ollama >/dev/null 2>&1; then
  MODEL="${OLLAMA_MODEL:-llama3}"
  echo "[*] Ollama found — pulling model '$MODEL' (Ctrl-C to skip)"
  ollama pull "$MODEL" || echo "[!] model pull skipped/failed; the offline fallback model will be used"
else
  echo "[!] Ollama not installed. The testbed will use its deterministic offline model."
  echo "    To use a real local model: https://ollama.com  then: ollama pull llama3"
fi

echo
echo "[*] Done. Next:"
echo "    source .venv/bin/activate"
echo "    ./run_server.sh baseline        # start one configuration"
echo "    ./run_attacks.sh                # sweep all three configs and compare"
