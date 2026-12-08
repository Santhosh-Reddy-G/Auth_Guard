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
| **crAPI** *(Docker profile)* | 4 | **1** | **0** | **25%** | **100%** | 1 | 9.87s |

crAPI's current safe benchmark scope covers the vehicle-location BOLA scenario. The other three safe findings in its ground-truth fixture are not mapped by this target configuration yet; the state-changing video conversion case is excluded.

Regenerate the scorecard and static demo bundle anytime:

```bash
authguard bench --target all --output bench/scorecard.json --export-demo
```

When running the benchmark from the AuthGuard API container, pass the mounted project config explicitly:

```bash
docker compose exec -T api authguard bench --target crapi --targets /app/targets.yaml --db /data/authguard.db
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
docker compose up --build -d
```
- **Dashboard:** `http://127.0.0.1:3000` (default password: `changeme`)
- **Internal API:** `http://127.0.0.1:8000/docs`
- **VulnShop Lab:** `http://127.0.0.1:8090`

To launch the local OWASP targets (VAmPI and Juice Shop):
```powershell
docker compose -f docker-compose.yml -f bench/targets/docker-compose.owasp.yml --profile owasp up --build -d
```
Check that the services are running before starting scans:
```powershell
docker compose -f docker-compose.yml -f bench/targets/docker-compose.owasp.yml --profile owasp ps
```

The API and lab services use `restart: unless-stopped`. VAmPI initializes its local database and fixture users on startup. Override its Alice/Bob passwords with `VAMPI_ALICE_PASSWORD` and `VAMPI_BOB_PASSWORD` in `.env`. Juice Shop uses its seeded Jim and Bender accounts; configure their passwords with `JUICESHOP_JIM_PASSWORD` and `JUICESHOP_BENDER_PASSWORD`. These credentials are independent from VulnShop's `ALICE_PASSWORD` and `BOB_PASSWORD`.

If Docker commands report that the Docker API is unavailable, start Docker Desktop and wait for its engine to become ready before running Compose. If a target is unhealthy, inspect its logs:

```powershell
docker compose -f docker-compose.yml -f bench/targets/docker-compose.owasp.yml --profile owasp logs --tail=100 vampi juiceshop api
```

### OWASP crAPI (official local lab)

crAPI runs from its official Compose project. AuthGuard reaches it over a private Docker network, while the crAPI web port remains bound to localhost. Do not point this target at a public deployment. Start AuthGuard first to create the shared network:

```powershell
docker compose up --build -d api dashboard
git clone --depth 1 https://github.com/OWASP/crAPI.git ..\crAPI
docker compose -f ..\crAPI\deploy\docker\docker-compose.yml -f .\bench\targets\docker-compose.crapi.yml --compatibility up -d crapi-web
```

The target defaults to crAPI's seeded `test@example.com` and `adam007@example.com` accounts, which each have a vehicle. Their lab passwords are in `.env.example` and can be overridden in `.env`. If you use custom accounts instead, make sure each has at least one vehicle. AuthGuard reads each account's vehicle list and tests the safe `GET /identity/api/v2/vehicle/{vehicleId}/location` route across accounts. Account and vehicle creation are never performed by AuthGuard; state-changing probes remain disabled. The host CLI uses `CRAPI_BASE=http://127.0.0.1:8888`; the Dockerized API uses the private `crapi-web` network address. The crAPI mapping is intentionally limited to the vehicle ownership scenario.

Start a scan from the dashboard by selecting **crapi**. From the CLI, run `authguard scan crapi`.

### 2. Local Development (Python + Node.js)
```bash
pip install -e ".[dev]"
cd dashboard
npm ci
cd ..
```

Start VulnShop, the API, and dashboard in one terminal:
```bash
authguard up
```

Run the benchmark against the bundled VulnShop lab:
```bash
authguard bench --target vulnshop --export-demo
```

Scan an allowlisted target:
```bash
authguard scan vulnshop
```

Export a run report:
```bash
authguard report <run_id> --format html --output report.html
```

### 3. Static Demo Mode (Vercel / Netlify)
Export a finished run and scorecard to `dashboard/public/demo/`, then build the Next.js dashboard with `NEXT_PUBLIC_DEMO_MODE=true`:
```bash
authguard export-demo --out dashboard/public/demo
cd dashboard
npm ci
NEXT_PUBLIC_DEMO_MODE=true npm run build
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
