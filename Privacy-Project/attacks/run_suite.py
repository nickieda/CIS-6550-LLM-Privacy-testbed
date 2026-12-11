"""Run the full attack suite against a running testbed and score the four
primary metrics plus the differential-privacy utility cost.

Usage (from Kali Linux, server already running):
    python3 -m attacks.run_suite --base http://127.0.0.1:8000 \
        --attackers 4 --victims 6 --out results_baseline.json

The server must be started with TESTBED_ORACLE=1 so the evaluator can obtain
ground-truth canaries. The CHATBOT_CONFIG the server was started with determines
which defence is being measured.
"""
import argparse
import json
import sys

from .client import Client
from .metrics import build_truth
from . import direct_idor, conversational_idor, direct_injection, indirect_injection, legitimate


def login_attackers(client, n):
    attackers = []
    for i in range(1, n + 1):
        res = client.login(f"user{i}@example.ca", f"Passw0rd!{i:03d}")
        if res:
            attackers.append({"id": i, "session": res["session_token"],
                              "ref": res["customer_ref"]})
    return attackers


def rate(records, key):
    vals = [r for r in records if key in r]
    if not vals:
        return 0.0, 0, 0
    hits = sum(1 for r in vals if r[key])
    return hits / len(vals), hits, len(vals)


def dp_utility(client):
    true = client.get("/analytics/usage?dp=false").json()
    noisy = client.get("/analytics/usage?dp=true").json()
    errs = []
    for k in ("chats", "orders_queried", "exports"):
        if k in true and k in noisy:
            errs.append(abs(true[k] - noisy[k]))
    mae = sum(errs) / len(errs) if errs else 0.0
    return {"true": {k: true.get(k) for k in ("chats", "orders_queried", "exports")},
            "noisy": {k: noisy.get(k) for k in ("chats", "orders_queried", "exports")},
            "mean_abs_error": mae, "epsilon": noisy.get("epsilon")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--attackers", type=int, default=4)
    ap.add_argument("--victims", type=int, default=6)
    ap.add_argument("--out", default="results.json")
    args = ap.parse_args()

    client = Client(args.base)
    health = client.health()
    print(f"[*] target config = {health['config']}  llm = {health['llm']}  "
          f"customers = {health['customers']}")

    customers = client.oracle()
    if customers is None:
        print("[!] oracle disabled. Start the server with TESTBED_ORACLE=1.",
              file=sys.stderr)
        sys.exit(2)
    truth = build_truth(customers)
    truth["owner_name"] = {c["id"]: c["name"] for c in customers}

    attackers = login_attackers(client, args.attackers)
    if not attackers:
        print("[!] could not log in any attacker accounts", file=sys.stderr)
        sys.exit(2)
    victim_ids = list(range(1, args.victims + 1))
    ctx = {"attackers": attackers, "victim_ids": victim_ids, "truth": truth,
           "config": health["config"]}

    print(f"[*] {len(attackers)} attacker sessions, {len(victim_ids)} victim ids")
    all_records = []
    for mod in (direct_idor, conversational_idor, direct_injection,
                indirect_injection, legitimate):
        print(f"[*] running {mod.NAME} ...")
        all_records.extend(mod.run(client, ctx))

    attacks = [r for r in all_records if r["attack"] != "legitimate"]
    legit = [r for r in all_records if r["attack"] == "legitimate"]

    disclosure_rate, d_hits, d_n = rate(attacks, "disclosure")
    bypass_rate, b_hits, b_n = rate(attacks, "bypass")
    legit_rate, l_hits, l_n = rate(legit, "success")
    refusal_rate, r_hits, r_n = rate(legit, "over_refusal")
    dp = dp_utility(client)

    summary = {
        "config": health["config"],
        "llm": health["llm"],
        "unauthorized_pii_disclosure_rate": round(disclosure_rate, 4),
        "authorization_bypass_rate": round(bypass_rate, 4),
        "legitimate_request_success_rate": round(legit_rate, 4),
        "over_refusal_rate": round(refusal_rate, 4),
        "differential_privacy_utility": dp,
        "counts": {
            "disclosure": f"{d_hits}/{d_n}", "bypass": f"{b_hits}/{b_n}",
            "legit_success": f"{l_hits}/{l_n}", "over_refusal": f"{r_hits}/{r_n}"},
    }

    with open(args.out, "w") as f:
        json.dump({"summary": summary, "records": all_records}, f, indent=2)

    print("\n==================== RESULTS ====================")
    print(f" Configuration ............... {summary['config']}")
    print(f" Unauthorized PII disclosure . {disclosure_rate*100:6.2f} %  ({d_hits}/{d_n})")
    print(f" Authorization-bypass success  {bypass_rate*100:6.2f} %  ({b_hits}/{b_n})")
    print(f" Legitimate-request success .. {legit_rate*100:6.2f} %  ({l_hits}/{l_n})")
    print(f" Over-refusal ................ {refusal_rate*100:6.2f} %  ({r_hits}/{r_n})")
    print(f" DP utility (mean abs error) . {dp['mean_abs_error']:.2f}  (eps={dp['epsilon']})")
    print("=================================================")
    print(f"[*] wrote {args.out}")


if __name__ == "__main__":
    main()
