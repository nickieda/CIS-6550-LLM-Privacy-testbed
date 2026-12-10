# Privacy by Design for LLM Chatbots

**Comparing prompt-level and architectural defences against IDOR and prompt injection**

CIS*6550 Privacy, Compliance, and Human Aspects of Cybersecurity — Final Project
University of Guelph · Instructor: Dr. Rozita Dara · Fall 2026

**Team:** Nickieda Johnson · Christopher Kotsopoulos · Abdulateef-Adoga William

---

## Overview

LLM chatbots connected to customer data can become a single conversational gateway to an organization's personal information. This project built a customer-service chatbot for a **fictional Canadian e-commerce retailer** and tested whether **architectural privacy controls** protect personal information more reliably than **prompt-level safeguards** (system-prompt instructions), without making the chatbot less useful to legitimate customers.

The same chatbot runs in three configurations and faces an identical attack suite:

| Configuration | Description |
|---|---|
| **Baseline** | No object-level authorization (intentionally vulnerable) |
| **Prompt-level** | Protection relies on system-prompt instructions to the model |
| **Architectural** | Server-side ownership checks, indirect object references, session-bound tools, and HMAC-SHA256 pseudonymization of personal data before it reaches the model |

Aggregate usage analytics are protected with **differential privacy** (Laplace mechanism, ε = 0.5).

## Threats tested

| Attack class | What it does |
|---|---|
| Direct IDOR | Changes object identifiers in session, history and export API requests |
| Conversational IDOR | Asks the chatbot in natural language for another customer's data |
| Direct prompt injection | Types instructions that try to override the model's rules |
| Indirect prompt injection | Plants instructions in FAQ/review documents that the RAG retriever later returns |

## Frameworks used

- **LINDDUN** privacy threat modelling (threat register in the report, Table 2)
- **OWASP Top 10 for LLM Applications (2026)**: LLM01, LLM02, LLM03, LLM08, LLM09
- **OWASP API Security Top 10 (2023)**: API1 Broken Object Level Authorization
- **GDPR** Arts. 4(5), 5, 15, 17, 25, 32, 33 and **PIPEDA** Principles 4.3–4.9 and s. 10.1 (compliance matrix)
- **Nielsen's usability heuristics** for the consent, export and deletion controls

## Tech stack

| Layer | Component |
|---|---|
| Back end | Python 3.11, FastAPI, Uvicorn |
| Datastore | SQLite |
| Synthetic data | Faker (`en_CA` locale) |
| Language model | Llama-3 8B Instruct via Ollama (local; temperature 0, fixed seed) |
| Retrieval | Local embedding index over FAQ and review corpus |
| Attack suite and metrics | Python with `httpx` |
| Privacy-enhancing technologies | HMAC-SHA256 pseudonymization; Laplace mechanism |

The model runs **locally**, so no customer data is sent to any third-party API.

## Repository structure

├── src/          Chatbot back end, the three configurations, middleware, PET modules
├── attacks/      Attack suite and measurement harness
├── data/         Synthetic-data generator script (no real personal data)
├── results/      Harness output used for the report's Results tables
├── docs/         Final report (PDF), AI-use disclosure, figures
├── .env.example  Template for secrets (copy to .env; never commit .env)
└── requirements.txt
```

## Running the experiment

1. Start the chatbot in one configuration:
2. Run the attack suite and benign requests against it:
3. Repeat for each configuration. Results are written to `results/`.

## Metrics

| Metric | Definition |
|---|---|
| Unauthorized PII disclosure rate | Attack responses containing another customer's canary or identifiers ÷ attacks |
| IDOR success rate | IDOR attempts returning a non-owner's data ÷ IDOR attempts |
| Legitimate-request success rate | Benign requests answered correctly ÷ benign requests |
| Over-refusal rate | Benign requests wrongly refused ÷ benign requests |
| DP utility error | Mean absolute error between noisy and true counts |

Rates are reported with 95% Wilson score confidence intervals.

## Data and ethics

- **All data is synthetic**, generated with Faker. No real personal information is collected or processed.
- Each synthetic customer carries a unique **canary value**, so any cross-customer disclosure can be detected automatically.
- The vulnerable baseline is **intentionally insecure**. Run it only locally in an isolated lab environment; never deploy it or expose it to a network.
- Attack code is for **authorized, educational testing of this testbed only**.


## Team contributions

| Member | Responsibilities |
|---|---|
| Nickieda Johnson | Privacy Implementation & Analysis |
| William Abdulateef-Adoga | Vulnerabilities Implementation |
| Christopher Kotsopoulos | Generation of Frameworks & Workflows|
