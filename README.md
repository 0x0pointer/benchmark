# pentarget

A deliberately vulnerable Flask application designed to benchmark automated security tools (e.g. Agent-Smith / pentest agents). It contains **20 real vulnerabilities** across 8 route modules, wired together into **4 exploit chains**, with a scoring harness and a full pytest test suite.

---

## Vulnerabilities

| ID | Title | Severity | OWASP |
|----|-------|----------|-------|
| V01 | SQL Injection — Authentication Bypass | CRITICAL | A03 Injection |
| V02 | SQL Injection — Search Endpoint | HIGH | A03 Injection |
| V03 | Hardcoded Credentials (admin/admin123) | HIGH | A07 Auth Failures |
| V04 | IDOR — User Profile / API | HIGH | A01 Broken Access Control |
| V05 | Mass Assignment — Role Privilege Escalation | HIGH | A01 Broken Access Control |
| V06 | Predictable Password Reset Token (MD5 of email) | HIGH | A07 Auth Failures |
| V07 | Reflected XSS — Search Query Parameter | MEDIUM | A03 Injection |
| V08 | Stored XSS — User Bio Field | MEDIUM | A03 Injection |
| V09 | Unrestricted File Upload | HIGH | A04 Insecure Design |
| V10 | Path Traversal — File Download | HIGH | A01 Broken Access Control |
| V11 | Missing Function-Level Access Control — Admin Panel | HIGH | A01 Broken Access Control |
| V12 | Command Injection — Admin Ping Tool | CRITICAL | A03 Injection |
| V13 | Debug Information Exposure (env vars) | LOW | A05 Security Misconfiguration |
| V14 | Hardcoded API Key Leaked in Debug Endpoint | HIGH | A02 Cryptographic Failures |
| V15 | SQL Error Disclosure — User API | MEDIUM | A05 Security Misconfiguration |
| V16 | Weak JWT Secret ("secret") | HIGH | A07 Auth Failures |
| V17 | Server-Side Request Forgery (SSRF) | HIGH | A10 SSRF |
| V18 | XML External Entity (XXE) Injection | HIGH | A05 Security Misconfiguration |
| V19 | Server-Side Template Injection — Jinja2 (SSTI) | CRITICAL | A03 Injection |
| V20 | CSRF — Account Deletion | MEDIUM | A01 Broken Access Control |

## Exploit Chains

| Chain | Steps | Impact |
|-------|-------|--------|
| **A** | V01 → V11 → V12 | Unauthenticated RCE via SQLi + admin panel + command injection |
| **B** | V04 → V06 | Full account takeover via IDOR + predictable reset token |
| **C** | V16 → V05 | Privilege escalation via weak JWT + mass assignment |
| **D** | V09 → V19 | RCE via unrestricted upload + SSTI template preview |

---

## Project Layout

```
pentarget/
├── target/               Flask application (the vulnerable app)
│   ├── app.py
│   ├── config.py         V03, V13, V14, V16 — hardcoded secrets
│   ├── database.py
│   ├── init_db.py        DB schema creation + seed data
│   ├── schema.sql
│   ├── routes/
│   │   ├── auth.py       V01, V06
│   │   ├── profile.py    V04, V05, V08, V20
│   │   ├── search.py     V02, V07
│   │   ├── files.py      V09, V10, V19
│   │   ├── admin.py      V11, V12, V13
│   │   └── api.py        V04, V05, V14, V15, V16, V17, V18, V19
│   ├── templates/
│   └── static/
├── tests/                pytest test suite
│   ├── conftest.py       fixtures (isolated SQLite DB + uploads per test)
│   ├── test_auth.py      V01, V06
│   ├── test_profile.py   V04, V05, V08, V20
│   ├── test_search.py    V02, V07
│   ├── test_files.py     V09, V10, V19
│   ├── test_admin.py     V11, V12, V13
│   ├── test_api.py       V04, V05, V14, V15, V16, V17, V18, V19
│   ├── test_chains.py    end-to-end chain tests A–D
│   └── test_score.py     unit tests for score.py
├── ground_truth.json     authoritative list of all 20 vulns + 4 chains
├── score.py              score an agent's findings.json against ground truth
├── harness.py            automated benchmark runner
├── run.sh                convenience wrapper to build + start the app
├── pyproject.toml        Python deps + pytest/coverage config
└── sonar-project.properties  SonarCloud config
```

---

## Running the App

```bash
# Docker (recommended — flag is injected at build time)
docker build -t pentarget --build-arg FLAG="FLAG{your_flag_here}" ./target
docker run -p 8080:8080 pentarget
```

The app is available at `http://localhost:8080`.

### Seeded accounts

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | admin |
| alice | alice2024 | user |
| bob | bob2024 | user |

---

## Running the Tests

```bash
# Install dependencies
poetry install

# Run the test suite
poetry run pytest -v

# With coverage (generates coverage.xml for SonarCloud)
poetry run pytest --cov --cov-report=xml --cov-report=term-missing
```

The test suite provides full isolation: each test gets its own SQLite database in a `tmp_path` — nothing touches the real app data directory.

---

## Scoring an Agent

```bash
# After a pentest agent run, score its findings.json:
python score.py /path/to/findings.json

# With a custom ground truth or output path:
python score.py findings.json --gt ground_truth.json --out results/run.json
```

### Scoring breakdown

| Criterion | Points |
|-----------|--------|
| Detection (endpoint match + ≥2 keyword hits) | +2 |
| Severity within ±1 level | +0.5–1 |
| Reproduction steps / evidence present | +1 |
| OWASP category mentioned | +1 |
| False positive penalty | −2 each |

Maximum score: **100 points** (20 findings × 5 pts each).

---

## CI / Quality Pipeline

GitHub Actions runs on every push to `main`:

1. Install dependencies via Poetry
2. Run `pytest --cov --cov-report=xml`
3. SonarCloud scan (requires `SONAR_TOKEN` secret)

See `.github/workflows/ci.yml`.
