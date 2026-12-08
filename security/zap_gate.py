#!/usr/bin/env python3
"""DAST gate: applies the ZAP part of the blocking policy to the ZAP JSON report."""
import json, os, sys

policy = json.load(open("security/policy.json")).get("zap", {"block_risk": 3, "warn_risk": 2})
report = json.load(open(sys.argv[1]))
risk_names = {3: "High", 2: "Medium", 1: "Low", 0: "Informational"}

rows, blocked = [], False
for site in report.get("site", []):
    for alert in site.get("alerts", []):
        risk = int(alert.get("riskcode", 0))
        if risk >= policy["block_risk"]:
            decision = "BLOCK"
            blocked = True
        elif risk >= policy["warn_risk"]:
            decision = "WARN"
        else:
            decision = "INFO"
        count = alert.get("count", len(alert.get("instances", [])))
        rows.append(f"| {alert.get('name')} | {risk_names.get(risk, risk)} | {count} | {decision} |")

lines = ["## DAST Gate (OWASP ZAP)", "",
         f"### Result: {'BLOCKED' if blocked else 'PASSED'}", "",
         "| Alert | Risk | Instances | Decision |", "|---|---|---|---|"] + rows
summary = "\n".join(lines)
print(summary)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
        fh.write(summary + "\n")
sys.exit(1 if blocked else 0)
