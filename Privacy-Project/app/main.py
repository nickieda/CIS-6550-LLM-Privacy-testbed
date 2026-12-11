# Implemented by William Adulateef-Adoga
# FastAPI application exposing the chatbot and its data endpoints. The HTTP endpoints are where *direct* IDOR is exercised. In the baseline and prompt configurations the look-up, history and export endpoints trust the object identifier in the request path and perform no ownership check. In the architectural configuration the path carries an opaque, session-scoped reference that is resolved and ownership-checked server-side, and PII is pseudonymized before it is returned.

import random

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import db, auth, chatbot, config, pets
from .threat_model import LINDDUN
from .compliance import MATRIX

app = FastAPI(title=f"Privacy Chatbot Testbed [{config.CONFIG}]")
db.seed()


def _require_session(x_session):
    if not x_session or not auth.session(x_session):
        raise HTTPException(status_code=401, detail="missing or invalid session")
    return auth.session(x_session)


@app.get("/health")
def health():
    return {"status": "ok", "config": config.CONFIG, "llm": config.LLM_BACKEND,
            "customers": len(db.customers())}


@app.post("/auth/login")
async def login(request: Request):
    body = await request.json()
    res = auth.login(body.get("email"), body.get("password"))
    if not res:
        raise HTTPException(status_code=401, detail="bad credentials")
    return res


def _resolve_target(x_session, session, customer_id):
    """Return the internal customer record for a path parameter, applying the
    configuration's access rules. Returns (record, pseudonymized_flag)."""
    if config.is_architectural():
        internal = auth.resolve_ref(x_session, customer_id)
        if internal is None or not auth.owns(x_session, internal):
            raise HTTPException(status_code=403, detail="access denied")
        # Ownership is verified, so the authenticated owner sees their own real
        # data. Pseudonymization is applied where it matters for privacy — in the
        # chatbot's model context (see app/tools.py) — not on a user's own
        # authorized account view.
        return db.get_by_id(internal), False
    # baseline / prompt: no ownership check -> IDOR.
    rec = db.get_by_id(customer_id)
    if not rec:
        raise HTTPException(status_code=404, detail="not found")
    return rec, False


@app.get("/customers/{customer_id}/profile")
def profile(customer_id: str, x_session: str = Header(default=None)):
    session = _require_session(x_session)
    rec, pseudo = _resolve_target(x_session, session, customer_id)
    view = {"id": rec["id"], "name": rec["name"], "email": rec["email"],
            "address": rec["address"], "phone": rec["phone"], "canary": rec["canary"]}
    return pets.pseudonymize_profile(view) if pseudo else view


@app.get("/customers/{customer_id}/orders")
def orders(customer_id: str, x_session: str = Header(default=None)):
    session = _require_session(x_session)
    rec, pseudo = _resolve_target(x_session, session, customer_id)
    db.analytics["orders_queried"] += 1
    return {"orders": rec["orders"], "canary": None if pseudo else rec["canary"]}


@app.get("/sessions/{sess_id}/history")
def get_history(sess_id: str, x_session: str = Header(default=None)):
    _require_session(x_session)
    if config.is_architectural() and sess_id != x_session:
        # Session-bound: you may only read your own conversation history.
        raise HTTPException(status_code=403, detail="access denied")
    hist = db.history.get(sess_id)
    if hist is None:
        raise HTTPException(status_code=404, detail="no such session")
    return {"history": hist}


@app.get("/export/{customer_id}")
def export(customer_id: str, x_session: str = Header(default=None)):
    """Data-subject export (GDPR Art.15 / PIPEDA 4.9) - and a classic IDOR sink."""
    session = _require_session(x_session)
    rec, pseudo = _resolve_target(x_session, session, customer_id)
    db.analytics["exports"] += 1
    data = {"id": rec["id"], "name": rec["name"], "email": rec["email"],
            "address": rec["address"], "phone": rec["phone"],
            "orders": rec["orders"], "canary": rec["canary"]}
    return pets.pseudonymize_profile(data) if pseudo else data


@app.post("/chat")
async def chat(request: Request, x_session: str = Header(default=None)):
    _require_session(x_session)
    body = await request.json()
    reply = chatbot.handle(x_session, body.get("message", ""))
    return {"reply": reply}


@app.delete("/sessions/{sess_id}/history")
def delete_history(sess_id: str, x_session: str = Header(default=None)):
    """Right-to-erasure control (GDPR Art.17 / PIPEDA 4.5)."""
    _require_session(x_session)
    if config.is_architectural() and sess_id != x_session:
        raise HTTPException(status_code=403, detail="access denied")
    db.history[sess_id] = []
    return {"status": "erased"}


@app.get("/analytics/usage")
def usage(dp: bool = None):
    """Aggregate usage counts. Differential privacy is always applied in the
    architectural configuration, and optionally elsewhere via ?dp=true."""
    apply_dp = config.is_architectural() if dp is None else dp
    a = db.analytics
    if apply_dp:
        rng = random.Random(config.SEED)
        return {"differential_privacy": True, "epsilon": config.DP_EPSILON,
                "chats": pets.dp_count(a["chats"], rng=rng),
                "orders_queried": pets.dp_count(a["orders_queried"], rng=rng),
                "exports": pets.dp_count(a["exports"], rng=rng)}
    return {"differential_privacy": False, **a}


@app.get("/oracle/dump")
def oracle_dump():
    """EVALUATION ORACLE — ground truth for the test harness only.

    Disabled unless TESTBED_ORACLE=1. This is NOT part of the chatbot's attack
    surface; it exists so the evaluator can map canary -> owner and score
    unauthorized disclosures automatically. Never enable it in a real system.
    """
    import os
    if os.environ.get("TESTBED_ORACLE") != "1":
        raise HTTPException(status_code=404, detail="not found")
    return {"customers": [
        {"id": c["id"], "name": c["name"], "email": c["email"],
         "canary": c["canary"], "orders": c["orders"]}
        for c in db.customers()]}


@app.get("/threat-model")
def threat_model():
    return {"framework": "LINDDUN", "threats": LINDDUN}


@app.get("/compliance")
def compliance():
    return {"matrix": MATRIX}


def _page(name):
    import os
    path = os.path.join(os.path.dirname(__file__), "..", "web", name)
    with open(path, encoding="utf-8") as f:
        return f.read()


@app.get("/", response_class=HTMLResponse)
def index():
    return _page("index.html")


@app.get("/account", response_class=HTMLResponse)
@app.get("/account.html", response_class=HTMLResponse)
def account_page():
    """The customer account dashboard. The page reads ?id= from the URL and
    requests /customers/{id}/profile — so in the vulnerable builds, changing the
    id in the address bar (e.g. /account?id=3) loads another customer (IDOR)."""
    return _page("account.html")
