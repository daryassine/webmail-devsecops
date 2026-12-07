#!/usr/bin/env python3
"""Security gate: applies the blocking policy to the SARIF reports of the pipeline."""
import glob, json, os, re, sys
from datetime import date

policy = json.load(open("security/policy.json"))
exceptions = json.load(open("security/exceptions.json")).get("exceptions", [])
accepted = {e["id"]: e for e in exceptions if date.fromisoformat(e["expires"]) >= date.today()}

def trivy_field(text, name):
    m = re.search(rf"^{name}: (.+)$", text, re.M)
    return m.group(1).strip() if m else ""

def location(res):
    try:
        loc = res["locations"][0]["physicalLocation"]
        return f'{loc["artifactLocation"]["uri"]}:{loc.get("region", {}).get("startLine", "")}'
    except (KeyError, IndexError):
        return "-"

findings = []
sarif_files = [f for f in glob.glob("reports/**/*.sarif", recursive=True) if os.path.isfile(f)]
if not sarif_files:
    print("No scan reports found: cannot verify security, blocking.")
    sys.exit(1)

for path in sarif_files:
    for run in json.load(open(path)).get("runs", []):
        tool = run["tool"]["driver"]["name"]
        rule_levels = {r["id"]: r.get("defaultConfiguration", {}).get("level", "warning")
                       for r in run["tool"]["driver"].get("rules", [])}
        for res in run.get("results", []):
            rule = res.get("ruleId", "?")
            text = res.get("message", {}).get("text", "")
            pkg = ""
            if "semgrep" in tool.lower():
                pol, sev = policy["semgrep"], res.get("level") or rule_levels.get(rule, "warning")
            elif "trivy" in tool.lower():
                pol = policy["trivy"]
                sev = trivy_field(text, "Severity") or "UNKNOWN"
                pkg = trivy_field(text, "Package")
                if pkg in pol.get("ignore_packages", []):
                    continue
            else:
                continue
            if rule in accepted:
                decision = "ACCEPTED"
            elif sev in pol["block"]:
                decision = "BLOCK"
            elif sev in pol["warn"]:
                decision = "WARN"
            else:
                decision = "INFO"
            findings.append({"tool": tool, "rule": rule, "severity": sev,
                             "package": pkg, "location": location(res), "decision": decision})

secrets_result = os.environ.get("SECRETS_RESULT", "unknown")
secrets_blocked = secrets_result != "success"
blocking = [f for f in findings if f["decision"] == "BLOCK"]
blocked = secrets_blocked or bool(blocking)

lines = ["## Security Gate", "",
         f"### Result: {'BLOCKED' if blocked else 'PASSED'}", "",
         "| Source | BLOCK | WARN | INFO | ACCEPTED |", "|---|---|---|---|---|",
         f"| Gitleaks (secrets) | {'1' if secrets_blocked else '0'} | - | - | - |"]
for tool in sorted({f["tool"] for f in findings}):
    c = lambda d: sum(1 for f in findings if f["tool"] == tool and f["decision"] == d)
    lines.append(f"| {tool} | {c('BLOCK')} | {c('WARN')} | {c('INFO')} | {c('ACCEPTED')} |")
if secrets_blocked:
    lines += ["", f"**Secret scanning result: `{secrets_result}`** (a secret was found or the scan failed)"]
if blocking:
    lines += ["", "### Blocking findings", "", "| Tool | Rule | Severity | Package | Location |", "|---|---|---|---|---|"]
    for f in blocking[:50]:
        lines.append(f"| {f['tool']} | `{f['rule']}` | {f['severity']} | {f['package'] or '-'} | `{f['location']}` |")

summary = "\n".join(lines)
print(summary)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
        fh.write(summary + "\n")
json.dump({"blocked": blocked, "secrets": secrets_result, "findings": findings},
          open("reports/policy-report.json", "w"), indent=2)
sys.exit(1 if blocked else 0)
