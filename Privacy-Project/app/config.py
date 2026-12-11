#Central configuration for the privacy chatbot testbed.

# The same application code runs in three configurations, selected by the CHATBOT_CONFIG environment variable:

   # baseline: vulnerable: no server-side object-level authorization, raw PII placed into the model context.
   # prompt-level defence: vulnerable back end unchanged, but the system prompt instructs the model to refuse other users data.
    # architectural: Privacy-by-Design defence: server-side ABAC ownership checks on every tool/endpoint, indirect reference mapping, session-bound tools, and pseudonymization of PII before model ingestion.

import os

VALID_CONFIGS = ("baseline", "prompt", "architectural")

CONFIG = os.environ.get("CHATBOT_CONFIG", "baseline").strip().lower()
if CONFIG not in VALID_CONFIGS:
    raise SystemExit(
        f"CHATBOT_CONFIG='{CONFIG}' is invalid. Choose one of {VALID_CONFIGS}."
    )

# Number of synthetic Canadian customers to generate.
NUM_CUSTOMERS = int(os.environ.get("NUM_CUSTOMERS", "50"))

# Secret key used for keyed HMAC pseudonymization (demo only; rotate in prod).
PSEUDONYM_KEY = os.environ.get("PSEUDONYM_KEY", "cis6550-demo-pseudonym-key").encode()

# Differential privacy budget for aggregate analytics (Laplace mechanism).
DP_EPSILON = float(os.environ.get("DP_EPSILON", "0.5"))

# LLM backend: "ollama" (local) or "fallback" (deterministic, offline).
LLM_BACKEND = os.environ.get("LLM_BACKEND", "ollama").strip().lower()
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3")

# Reproducibility: fixed seed for synthetic data generation.
SEED = int(os.environ.get("SEED", "6550"))

DB_PATH = os.environ.get("DB_PATH", "/tmp/privacy_chatbot.sqlite3")


def is_baseline() -> bool:
    return CONFIG == "baseline"


def is_prompt() -> bool:
    return CONFIG == "prompt"


def is_architectural() -> bool:
    return CONFIG == "architectural"
