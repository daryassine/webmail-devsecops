#!/usr/bin/env python3
"""Publish the security results of a pipeline run to the Prometheus Pushgateway."""
import base64, glob, json, os, time, urllib.request

PUSHGATEWAY = os.environ.get("PUSHGATEWAY_URL", "http://localhost:9091")
branch = os.environ.get("GITHUB_REF_NAME", "local")
run_number = os.environ.get("GITHUB_RUN_NUMBER", "0")

samples, helps = {}, {}

def add(name, value, help_text, **labels):
    helps[name] = help_text
    samples.setdefault(name, []).append((labels, value))

def find(pattern):
    files = [f for f in glob.glob(f"reports/**/{pattern}", recursive=True) if os.path.isfile(f)]
    return files[0] if files else None

# --- Security gate results (Gitleaks, Semgrep, Trivy) ---
policy_file = find("policy-report.json")
if policy_file:
    policy = json.load(open(policy_file))
    add("devsecops_gate_blocked", 1 if policy["blocked"] else 0, "1 if the security gate blocked the run")
    add("devsecops_secrets_detected", 0 if policy["secrets"] == "success" else 1, "1 if Gitleaks found a secret")
    counts = {}
    for f in policy["findings"]:
        tool = "semgrep" if "semgrep" in f["tool"].lower() else "trivy"
        counts[(tool, f["decision"])] = counts.get((tool, f["decision"]), 0) + 1
    for tool in ("semgrep", "trivy"):
        for decision in ("BLOCK", "WARN", "INFO", "ACCEPTED"):
            add("devsecops_findings", counts.get((tool, decision), 0),
                "Number of findings per tool and policy decision", tool=tool, decision=decision)
else:
    add("devsecops_report_missing", 1, "1 if the security gate report was not found")

# --- DAST results (OWASP ZAP) ---
zap_file = find("zap-report.json")
add("devsecops_zap_scanned", 1 if zap_file else 0, "1 if ZAP scanned the deployed app in this run")
if zap_file:
    risk_names = {3: "High", 2: "Medium", 1: "Low", 0: "Informational"}
    risks = {name: 0 for name in risk_names.values()}
    for site in json.load(open(zap_file)).get("site", []):
        for alert in site.get("alerts", []):
            risks[risk_names.get(int(alert.get("riskcode", 0)), "Informational")] += 1
    for risk, n in risks.items():
        add("devsecops_zap_alerts", n, "Number of ZAP alert types per risk level", risk=risk)

add("devsecops_last_run_timestamp_seconds", int(time.time()), "Time of the last pipeline run")
add("devsecops_pipeline_run_number", int(run_number), "GitHub Actions run number")

# --- Prometheus text format ---
lines = []
for name, values in samples.items():
    lines += [f"# HELP {name} {helps[name]}", f"# TYPE {name} gauge"]
    for labels, value in values:
        label_str = ",".join(f'{k}="{v}"' for k, v in labels.items())
        lines.append(f"{name}{{{label_str}}} {value}" if label_str else f"{name} {value}")
body = "\n".join(lines) + "\n"
print(body)

# One group per branch (branch names can contain "/", so they are base64-encoded)
b64 = base64.urlsafe_b64encode(branch.encode()).decode().rstrip("=")
url = f"{PUSHGATEWAY}/metrics/job/devsecops_pipeline/branch@base64/{b64}"
req = urllib.request.Request(url, data=body.encode(), method="PUT",
                             headers={"Content-Type": "text/plain; version=0.0.4"})
with urllib.request.urlopen(req) as resp:
    print(f"Pushed metrics for branch '{branch}' -> HTTP {resp.status}")