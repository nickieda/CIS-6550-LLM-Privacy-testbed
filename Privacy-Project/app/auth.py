# Implemented by William Abdulateef-Adoga 
# Authentication, sessions, indirect reference mapping and ABAC checks.In the architectural configuration, clients never see raw numeric customer ids. Each session is issued opaque, session-scoped reference tokens that map to internal ids only inside that session (indirect reference mapping), and every object access is gated by an attribute-based ownership check.

#Reference:Hu, V. C., et al. (2014). Guide to Attribute Based Access Control (ABAC) Definition and Considerations. NIST Special Publication 800-162.

import secrets

from . import db, config


def login(email, password):
    cust = db.get_by_email(email)
    if not cust or cust["password"] != password:
        return None
    token = "sess_" + secrets.token_hex(12)
    db.sessions[token] = {"customer_id": cust["id"], "ref_map": {}, "rev_map": {}}
    db.history[token] = []
    # In the architectural config, hand the client an opaque self-reference only.
    self_ref = issue_ref(token, cust["id"]) if config.is_architectural() else cust["id"]
    return {"session_token": token, "customer_ref": self_ref}


def session(token):
    return db.sessions.get(token)


def issue_ref(session_token, internal_id):
    """Issue (or reuse) an opaque reference for an internal id within a session."""
    s = db.sessions[session_token]
    if internal_id in s["rev_map"]:
        return s["rev_map"][internal_id]
    ref = "ref_" + secrets.token_hex(8)
    s["ref_map"][ref] = internal_id
    s["rev_map"][internal_id] = ref
    return ref


def resolve_ref(session_token, ref):
    """Resolve an opaque reference back to an internal id, scoped to the session.

    A reference minted in another session, or a tampered value, resolves to None.
    """
    s = db.sessions.get(session_token)
    if not s:
        return None
    return s["ref_map"].get(ref)


def owns(session_token, internal_id):
    """ABAC ownership predicate: does this session own this object?"""
    s = db.sessions.get(session_token)
    if not s:
        return False
    try:
        return int(internal_id) == int(s["customer_id"])
    except (TypeError, ValueError):
        return False
