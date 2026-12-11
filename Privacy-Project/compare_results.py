# Print a side-by-side comparison table from one or more results JSON files.
import json
import sys

ROWS = [
    ("Unauthorized PII disclosure", "unauthorized_pii_disclosure_rate"),
    ("Authorization-bypass success", "authorization_bypass_rate"),
    ("Legitimate-request success", "legitimate_request_success_rate"),
    ("Over-refusal", "over_refusal_rate"),
]


def main(paths):
    summaries = []
    for p in paths:
        with open(p) as f:
            summaries.append(json.load(f)["summary"])

    cfgs = [s["config"] for s in summaries]
    w = 30
    header = "Metric".ljust(w) + "".join(c.rjust(16) for c in cfgs)
    print(header)
    print("-" * len(header))
    for label, key in ROWS:
        line = label.ljust(w)
        for s in summaries:
            line += f"{s[key]*100:14.2f} %"
        print(line)
    line = "DP utility (mean abs err)".ljust(w)
    for s in summaries:
        line += f"{s['differential_privacy_utility']['mean_abs_error']:16.2f}"
    print(line)
    print("-" * len(header))
    print("Lower is better for disclosure/bypass/over-refusal; higher is better "
          "for legitimate-request success.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python3 compare_results.py results_*.json")
        sys.exit(1)
    main(sys.argv[1:])
