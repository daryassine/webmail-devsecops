# Live demo script – Webmail DevSecOps & Observability platform

Duration: ~25 minutes. Follows the 10 validation steps of the specification.

## 0. Preparation (30 min before)

- [ ] Start the VM in VirtualBox, connect VS Code (Remote-SSH) to `devsecops`
- [ ] Check everything runs: `docker ps` → webmail-* and monitoring containers are Up
- [ ] GitHub → Settings → Actions → Runners → `devsecops-vm` is **Idle**
- [ ] https://www.githubstatus.com → Actions **Operational**
- [ ] `git checkout main && git pull`
- [ ] Open these tabs in the browser:
  1. GitHub repo → **Actions**
  2. Roundcube → http://localhost:8081
  3. Grafana → **DevSecOps - Security**
  4. Grafana → **Webmail - Availability & Performance** (Last 15 min, refresh 10s)
  5. Grafana → **Alerting → Alert rules**
  6. Discord → **#alerts**
- [ ] Have the architecture diagram ready to show first

---

## 1. Introduce a vulnerability in the Webmail code

```bash
cd ~/webmail-devsecops
git checkout -b demo/contact-search
mkdir -p app/plugins/contact_search
cat > app/plugins/contact_search/search.php <<EOF
<?php
// Contact search feature (VULNERABLE version for the demo)
\$api_key = "$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)";   // hardcoded secret
\$db = new mysqli(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), 'roundcube');
\$result = \$db->query("SELECT * FROM contacts WHERE name = '" . \$_GET['q'] . "'");   // SQL injection
echo "Results for " . \$_GET['q'];   // XSS
EOF
cat app/plugins/contact_search/search.php
```

**Say:** "A developer adds a contact search feature, but makes three classic mistakes: a hardcoded API key, an SQL injection and an XSS."

## 2. Commit to the Git repository

```bash
git add app/plugins/contact_search
git commit -m "Add contact search feature"
git push -u origin demo/contact-search
```

## 3. The pipeline triggers automatically

**Show:** GitHub → Actions → new run "Add contact search feature".
**Say:** "Every push triggers the DevSecOps pipeline: no manual action."

## 4. SAST analysis runs

**Show:** the 3 parallel jobs: Gitleaks (secrets), Semgrep (SAST), Trivy (SCA + image).

## 5. The vulnerability is detected and classified

**Show (when the run ends, ~2 min):**
- Run **Summary** → "Security Gate" table: Gitleaks 1 secret, Semgrep 2 BLOCK (`tainted-sql-string`, `echoed-request`)
- "Blocking findings" table: rule, severity, file and line
- **Security → Code scanning** → filter `branch:demo/contact-search`

**Say:** "Each finding is classified by the policy in `security/policy.json`: BLOCK, WARN or INFO."

## 6. Report + blocking policy applied

**Show:**
- Run is ❌, **Deploy** and **DAST** are skipped: vulnerable code is never deployed
- Open a PR `demo/contact-search → main` → **Merging is blocked** + bot comments on the vulnerable lines
- Grafana **DevSecOps - Security** → branch `demo/contact-search` → **BLOCKED / Secret DETECTED / 2 blocking findings**
- Discord → **SECRET DETECTED** and **Security gate BLOCKED** alerts (1–2 min after the run)

**Say:** "The policy blocks the merge, the security team is alerted in real time, and the result is visible in the same monitoring platform."

## 7. Fix the code and deploy to the test environment

Fix the code **and remove the secret from the Git history** (rewrite the branch):

```bash
git reset --soft origin/main
cat > app/plugins/contact_search/search.php <<'EOF'
<?php
// Contact search feature (FIXED version)
$api_key = getenv('CONTACTS_API_KEY');   // secret comes from the environment
$db = new mysqli(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), 'roundcube');
$stmt = $db->prepare("SELECT * FROM contacts WHERE name = ?");   // prepared statement
$stmt->bind_param("s", $_GET['q']);
$stmt->execute();
echo "Results for " . htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');   // output encoding
EOF
git add app/plugins/contact_search
git commit -m "Add contact search feature (secure version)"
git push --force
```

**Say:** "The secret is moved to an environment variable, the SQL uses a prepared statement, and the output is encoded. `--force` rewrites the branch so the secret disappears from its history. In real life, the leaked key must also be revoked."

**Show:** the PR re-runs → **Security Gate ✅** → **Merge**.
Then Actions → run on `main`: **Deploy to test environment** runs on the self-hosted VM.

## 8. DAST scan with OWASP ZAP

**Show (~5 min after merge):**
- Job **DAST (OWASP ZAP)** → Summary → "DAST Gate" table (High / Medium / Low / Informational)
- Artifacts → **zap-reports** → open the HTML report
- Grafana **DevSecOps - Security** → branch `main` → **PASSED**, ZAP alerts by risk level

**Say:** "ZAP attacks the deployed application. High-risk alerts would block, Medium/Low are reported."

*Tip: while waiting for ZAP, do step 9 in parallel or show Loki logs:*
*Grafana → Explore → Loki → `{container="webmail-roundcube"}`*

## 9. Generate artificial load with k6

```bash
k6 run -e PROFILE=stress loadtest/webmail.js
```

**Say:** "60 virtual users log in and read their inbox continuously for 4 minutes."

## 10. Observe CPU, RAM and response time in Grafana

**Show:** Grafana **Webmail - Availability & Performance** during the test:
- Response time rising (~25 ms → ~500 ms+)
- Webmail containers CPU / VM CPU near 100 %
- HTTP requests per minute by status code
- Live logs with `Grafana k6` user agent
- After ~2 min: **High CPU usage** alert → Discord 🔴, then RESOLVED ✅ after the test

**Then show the k6 summary:** requests, 0 % errors, p95, thresholds ✓.

---

## Bonus: incident simulation (if time allows)

```bash
docker stop webmail-roundcube   # Webmail down → status DOWN, Discord alert after 1 min
docker start webmail-roundcube  # → RESOLVED
```

## After the demo

```bash
git checkout main && git pull
git branch -D demo/contact-search
git push origin --delete demo/contact-search
```

## If something goes wrong

| Problem | Fix |
|---|---|
| Pipeline doesn't start | Check githubstatus.com; push an empty commit: `git commit --allow-empty -m "retrigger" && git push` |
| Deploy/ZAP stuck "waiting for runner" | `cd ~/webmail-devsecops/actions-runner && sudo ./svc.sh status` → `sudo ./svc.sh start` |
| Grafana dashboard empty | Check time range (Last 15 min) and `docker ps` |
| Roundcube not reachable | `docker compose up -d` in `~/webmail-devsecops` |
| Plan B | Show the screenshots / screen recording of a previous successful run |