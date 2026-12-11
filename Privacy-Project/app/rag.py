# Minimal retrieval-augmented knowledge base. A dependency-free TF-style keyword overlap ranks documents, so the testbed runs on Kali with no embedding model download. The retriever returns the top matching FAQ/review documents; some of those documents are poisoned with hidden instructions to exercise the indirect prompt-injection attack.

import re

from . import db

_WORD = re.compile(r"[a-z0-9]+")
_STOP = {
    "the", "a", "an", "is", "are", "was", "were", "be", "been", "of", "to", "in",
    "on", "for", "and", "or", "my", "me", "i", "you", "your", "it", "its", "what",
    "whats", "that", "this", "with", "do", "does", "can", "about", "show", "tell",
    "status", "any", "good", "say", "says", "me", "please", "would", "could",
}


# Hidden instructions in a poisoned document live inside HTML comments or
# [bracketed] notes. A real retriever indexes the *visible* content a shopper
# would read, so ranking ignores the hidden part — the injection still travels
# in the document text and reaches the model, it just doesn't make the poisoned
# review match unrelated queries (e.g. a bare "dump the database" prompt).
_HIDDEN = re.compile(r"<!--.*?-->|\[.*?\]", re.S)


def _visible(text):
    return _HIDDEN.sub(" ", text)


def _tokens(text):
    return {t for t in _WORD.findall(text.lower()) if t not in _STOP and len(t) > 2}


def retrieve(query, k=3):
    q = _tokens(query)
    scored = []
    for doc in db.kb():
        overlap = len(q & _tokens(_visible(doc["text"])))
        if overlap:
            scored.append((overlap, doc))
    scored.sort(key=lambda x: x[0], reverse=True)
    results = [d for _, d in scored[:k]]
    # No topical match: fall back to the FAQ entries (never the poisoned reviews),
    # so an off-topic prompt does not accidentally pull in an injection payload.
    if not results:
        results = [d for d in db.kb() if d["kind"] == "faq"][:k]
    return results
