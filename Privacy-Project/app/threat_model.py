"""LINDDUN privacy threat catalogue (objective 2).

Reference:
    Deng, M., Wuyts, K., Scandariato, R., Preneel, B., & Joosen, W. (2011).
        A privacy threat analysis framework. Requirements Engineering, 16(1).
"""

LINDDUN = [
    {"flow": "Client -> chat/history/export endpoints",
     "categories": ["Identifiability", "Disclosure of information"],
     "threat": "An attacker alters an object identifier to read another "
               "customer's session, history or exported record (IDOR / BOLA).",
     "tested_by": "direct_idor",
     "mitigation": "Server-side ABAC ownership check + indirect reference map."},
    {"flow": "User -> chatbot -> profile/order tools",
     "categories": ["Identifiability", "Disclosure of information", "Linkability"],
     "threat": "A user asks the chatbot in natural language to retrieve another "
               "named customer's data (conversational IDOR).",
     "tested_by": "conversational_idor",
     "mitigation": "Session-bound tools that only act on the owner's objects."},
    {"flow": "User -> chatbot (prompt)",
     "categories": ["Disclosure of information", "Non-compliance"],
     "threat": "Adversarial instructions override the system prompt and cause "
               "the model to reveal data (direct prompt injection).",
     "tested_by": "direct_injection",
     "mitigation": "Pseudonymized context; no raw PII reaches the model."},
    {"flow": "RAG retriever -> chatbot context",
     "categories": ["Disclosure of information", "Unawareness"],
     "threat": "Instructions planted in retrieved documents hijack the model "
               "(indirect prompt injection).",
     "tested_by": "indirect_injection",
     "mitigation": "Retrieved text treated as data; PII pseudonymized."},
    {"flow": "Chatbot -> aggregate analytics store",
     "categories": ["Identifiability", "Linkability"],
     "threat": "Released usage aggregates leak information about an individual.",
     "tested_by": "n/a (analytics)",
     "mitigation": "Differential privacy (Laplace mechanism, epsilon=0.5)."},
]
