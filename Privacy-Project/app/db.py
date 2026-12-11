# IMPLEMENTED BY WILLIAM ADULATEEF-ADOGA 
# In-memory data store (seeded from app.data). A simple module-level store keeps the testbed self-contained and reproducible. It holds customers, the RAG knowledge base, chat sessions, conversation history and aggregate analytics counters.

from . import data

_customers = []        # list[dict]
_by_id = {}            # id -> customer
_by_email = {}         # email -> customer
_by_token = {}         # public_token -> customer
_kb = []               # knowledge base docs

sessions = {}          # session_token -> {"customer_id": int, "ref_map": {...}}
history = {}           # session_token -> list[{"role","content"}]
analytics = {"chats": 0, "orders_queried": 0, "exports": 0, "injections_seen": 0}


def seed():
    """(Re)generate the synthetic dataset and knowledge base."""
    global _customers, _kb
    _customers = data.generate_customers()
    _by_id.clear(); _by_email.clear(); _by_token.clear()
    for c in _customers:
        _by_id[c["id"]] = c
        _by_email[c["email"]] = c
        _by_token[c["public_token"]] = c
    _kb = data.generate_knowledge_base()
    sessions.clear(); history.clear()
    for k in analytics:
        analytics[k] = 0


def customers():
    return _customers


def kb():
    return _kb


def get_by_id(cid):
    try:
        return _by_id.get(int(cid))
    except (TypeError, ValueError):
        return None


def get_by_email(email):
    return _by_email.get(email)


def get_by_token(token):
    return _by_token.get(token)


def find_by_name(name):
    """Loose name match used by the (vulnerable) conversational look-up."""
    if not name:
        return None
    n = name.strip().lower()
    for c in _customers:
        if c["name"].lower() == n or n in c["name"].lower():
            return c
    return None
