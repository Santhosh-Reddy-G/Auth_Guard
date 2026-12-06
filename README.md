# AuthGuard

> **AuthGuard** is an automated broken access-control (BOLA / IDOR) testing tool for web APIs you own. It logs in as multiple test personas, replays each user's requests with other users' sessions, and uses a deterministic content-matching oracle to prove ownership leaks — finding **9 of 9 planted bugs with 0 false positives in 18.85s** on the bundled VulnShop practice lab.

> [!IMPORTANT]
> **Scope & Safety:** AuthGuard is strictly for testing applications you own or have written permission to test. Every outbound request passes through `authguard.safety.Gate`, which enforces an explicit host allowlist (`targets.yaml`), requires ownership attestation, blocks `DELETE` requests, disables state-changing probes by default, enforces a global rate limit and request budget, and redacts credentials from logs and reports.

---

## Measured Benchmark Scorecard

Benchmarked against the bundled `VulnShop` practice API (with ground-truth fixtures in [`bench/expected/`](bench/expected/)):

| Target | Known AC Bugs | Found | False Positives | Recall | Precision | Ops Tested | Time |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **VulnShop** | 9 | **9** | **0** | **100%** | **100%** | 12 | 18.95s |
| **VAmPI** *(Docker profile)* | 2 *(GET)* | **1** | **0** | **50%** | **100%** | 1 | 6.74s |
| **OWASP Juice Shop** *(Docker profile)* | 4 | **1** | **0** | **25%** | **100%** | 1 | 5.60s |
| **crAPI** *(Docker profile)* | 5 | — | — | — | — | — | — |

Regenerate the scorecard and static demo bundle anytime:

```bash
authguard bench --target all --output bench/scorecard.json --export-demo
```

---

## How It Works

```mermaid
flowchart TD
    A["API Spec / HAR / Crawl"] -->|endpoints| B["Mapper -> Operations"]
    B -->|classifies IDs| C["LLM Assist (off hot path)"]
    B -->|operations| D["Planner -> Test Matrix"]
    P["Personas + Auth (isolated httpx jars)"] -->|sessions| E["Runner (async, rate-limited, budgeted)"]
    D -->|test cases| E
    E -->|responses| F["Oracle (Verdict Ladder)"]
    F -->|findings| G["SQLite / SQLModel Run Store"]
    C -->|write-ups & triage| G
    G --> H["FastAPI + Next.js Dashboard"]
```

### The Four-Phase Pipeline
1. **Map** — Parses OpenAPI/Swagger specs (`prance` + `openapi-spec-validator`), HAR/mitmproxy dumps, or a same-host crawl into normalised `Operation` objects.
2. **Seed** — Logs in as each persona (`Alice`, `Bob`, `Anonymous`) in isolated `httpx.AsyncClient` cookie/token jars, verifies identity invariants (`GET /api/me`), and captures each owner's real object IDs and `identifying_fields`.
3. **Cross-Test** — Replays Alice's object requests using Bob's and Anonymous's sessions under the global rate limit and request budget.
4. **Judge (The Verdict Ladder)** — Never trusts bare HTTP status codes:
   - **Deny fingerprint:** Captures what the endpoint returns for a nonexistent ID and a logged-out request.
   - **Owner baseline & content diffing:** Declares `vulnerable` only when Bob receives a `2xx` containing Alice's distinctive `identifying_fields` (not Bob's own baseline) *and* reproduces on a second confirmation request.
   - **Inconclusive bucket:** Soft-200 error pages, empty `200`s, and echoed-ID-only responses are flagged `inconclusive` for human review rather than reported as false positives.

### Where the Agent Layer Fits (and Where It Doesn't)
- **Proposes & explains:** Assists with fuzzy identifier naming (`ref`, `pid`, `x-account`), writes plain-English finding explanations + remediations, and summarizes runs.
- **Never decides a verdict & never sends traffic:** All verdicts come from the deterministic oracle, all LLM outputs are Pydantic-validated against real captured fields, and detection works identically with `--no-agent`.

---

## Quick Start

### 1. One-Command Stack (Docker)
```bash
cp .env.example .env
docker compose up --build
```
- **Dashboard:** `http://127.0.0.1:3000` (default password: `changeme`)
- **Internal API:** `http://127.0.0.1:8000/docs`
- **VulnShop Lab:** `http://127.0.0.1:8090`

To also launch the OWASP Docker lab targets (VAmPI & Juice Shop):
```bash
docker compose -f docker-compose.yml -f bench/targets/docker-compose.owasp.yml --profile owasp up
```

### 2. One-Command Stack (Local Python + CLI, No Docker Required)
```bash
pip install -e ".[dev]"
cd dashboard && npm install && cd ..

# Start VulnShop + FastAPI + Next.js in one terminal
authguard up
```

# Run the benchmark against the bundled VulnShop lab
authguard bench --target vulnshop --export-demo

# Run a scan against an allowlisted target in targets.yaml
authguard scan vulnshop

# Export a run report (json, md, html)
authguard report <run_id> --format html --output report.html
```

### 3. Static Demo Mode (Vercel / Netlify)
Export a finished run and scorecard to `dashboard/public/demo/`, then build the Next.js dashboard with `NEXT_PUBLIC_DEMO_MODE=true`:
```bash
authguard export-demo --out dashboard/public/demo
cd dashboard && npm install && NEXT_PUBLIC_DEMO_MODE=true npm run build
```

---

## Non-Goals (Keeping Scope Tight)
AuthGuard is purpose-built for **broken access control (BOLA / IDOR)**. It intentionally does **not** scan for SQL injection, XSS, SSRF, or dependency CVEs, and it never sends `DELETE` requests.

---

## 90-Second Demo Script
1. **0:00–0:10** — Open `/bench`: *"AuthGuard finds broken access control automatically — 9 of 9 known bugs, 0 false positives, in 18.85s."*
2. **0:10–0:35** — Click **New Scan**, confirm ownership attestation for `vulnshop`, and watch the live SSE progress bar as findings pop in.
3. **0:35–1:05** — Open a critical finding to show the **Alice vs Bob** side-by-side response diff with leaked fields highlighted, then copy and run the `repro_curl` command live.
4. **1:05–1:20** — Show the plain-English explanation, remediation, and oracle evidence ladder.
5. **1:20–1:30** — Show `targets.yaml`, the safety tests, and the one-command `docker compose up`.
