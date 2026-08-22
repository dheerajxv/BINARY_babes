# 🛡️ PERIMETER

> **A self-learning external attack-surface auditor and multi-signal risk correlation engine built entirely as composed [webcmd](https://webcmd.dev) adapters.**
>
> *Built for the **SLAB Hackathon (webcmd × NIT Hamirpur)**, Aug 22, 2026.*  
> *Author: **BINARY_babes** (`dheerajxv`)*

---

## 🎯 Executive Overview & The Problem

Auditing a domain's external security posture today forces security engineers, red teams, and AI agents to manually visit disparate, non-standardized tools, copy-paste outputs, and mentally stitch together the findings:

- **SSL Labs**: TLS version, cert validity, cipher suite strength, handshake grade.
- **Security Headers (`securityheaders.com`)**: Missing HTTP security headers (CSP, HSTS, X-Frame-Options).
- **Certificate Transparency (`crt.sh`)**: Subdomain mining and certificate history.
- **Shodan InternetDB**: Open network ports, sensitive database exposures (Redis, Mongo, MySQL), CVEs.
- **HaveIBeenPwned**: Domain credential leaks and historical breach catalogs.
- **Email Authentication Probes**: SPF records, DMARC enforcement policies (`p=reject`/`p=none`), and RFC 9116 `security.txt` disclosure policies.
- **Local Network Probes**: DNS nameservers, SOA hostmasters, and live TCP latency meters.

None of these services expose a clean, unified, agent-friendly command surface. This is the exact gap [webcmd](https://webcmd.dev) is built to solve: **explore once, compile into deterministic adapters, and compose into high-level intelligence**.

### Why Correlation Beats Aggregation
Stitching 7 JSON blobs side-by-side is just aggregation. **Perimeter's core innovation is its Multi-Signal Correlation Engine**: it reasons *across* tools to uncover compound exposures that no individual tool can see alone (e.g., stale subdomains with valid certs but no DNS records, or exposed database ports on breached domains).

---

## ⚡ Proving the webcmd Value Proposition

webcmd's core claim is that compiling multi-step browser explorations into typed adapters dramatically cuts token spend and latency. **Perimeter doesn't just claim this — it measures, benchmarks, and displays it on every single run:**

```json
"telemetry": {
  "run_type": "compiled",
  "tokens_used": 385,
  "duration_ms": 977,
  "comparison_to_first_run": {
    "tokens_used": 6220,
    "duration_ms": 26787,
    "reduction_pct": 93.8,
    "latency_reduction_pct": 96.4
  }
}
```

- **Token Spend**: Drops from **6,220 tokens** (raw multi-step LLM DOM exploration) down to **~385 tokens** (**93.8% token reduction**).
- **Latency**: Drops from **~26.8 seconds** down to **~0.98 seconds** (**96.4% speedup**).

---

## 🏗️ Architecture & Composed Flow

```
                               ┌─────────────────────────────────────────┐
                               │     webcmd perimeter scan <domain>      │
                               │   (Top-Level Composed Orchestrator)     │
                               └────────────────────┬────────────────────┘
                                                    │
                 ┌──────────────┬───────────────────┼──────────────────┬──────────────┐
                 ▼              ▼                   ▼                  ▼              ▼
           ┌───────────┐  ┌───────────┐       ┌───────────┐      ┌───────────┐  ┌───────────┐
           │  sslabs   │  │  headers  │       │   crtsh   │      │  shodan   │  │ emailauth │ ...
           │  PUBLIC   │  │  PUBLIC   │       │  PUBLIC   │      │  PUBLIC   │  │  PUBLIC   │
           └─────┬─────┘  └─────┬─────┘       └─────┬─────┘      └─────┬─────┘  └─────┬─────┘
                 └──────────────┴───────────────────┼──────────────────┴──────────────┘
                                                    ▼
                               ┌─────────────────────────────────────────┐
                               │        Multi-Signal Correlation         │
                               │  - Shadow Asset Detection (crtsh + DNS) │
                               │  - Compound Exposure (Shodan + HIBP)    │
                               │  - Email Spoofing Risk (DNS + Web)      │
                               │  - Supply-Chain Risk (Scripts + CSP)    │
                               │  - Cryptographic Perimeter Strength     │
                               └────────────────────┬────────────────────┘
                                                    ▼
                               ┌─────────────────────────────────────────┐
                               │       Explainable Scoring & UI          │
                               │  - Base 100 Posture Score (Grade A+ - F)│
                               │  - Itemized Point Deductions Table      │
                               │  - Provenance Attribution Timestamps    │
                               │  - SOC Dark Web Dashboard & CLI Output  │
                               └─────────────────────────────────────────┘
```

---

## 🧩 The 7 Composed webcmd Leaf Adapters

| Leaf Adapter | CLI Command | Strategy | Target Data & Operations |
|---|---|---|---|
| **TLS / SSL Scanner** | `webcmd sslabs scan <domain>` | `Strategy.PUBLIC` | Native TLS socket handshake measuring cert expiration countdown, protocol (`TLSv1.3`), cipher strength, SANs, and TLS grade. |
| **Security Headers** | `webcmd headers check <domain>` | `Strategy.PUBLIC` | Audits HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `Permissions-Policy`, etc.) & extracts 3rd-party script origins. |
| **CT Subdomains** | `webcmd crtsh subdomains <domain>` | `Strategy.PUBLIC` | Mines Certificate Transparency logs on `crt.sh`, deduplicates subdomains, and runs live async DNS verification to catch shadow/stale assets. |
| **Shodan InternetDB** | `webcmd shodan ports <domain>` | `Strategy.PUBLIC` | Queries Shodan InternetDB for open ports, vulnerabilities/CVEs, and sensitive database services (Redis, MongoDB, MySQL, Postgres). |
| **Email Authentication** | `webcmd emailauth check <domain>` | `Strategy.PUBLIC` | Evaluates email spoofing defenses (`SPF`, `DMARC` policies) and verifies RFC 9116 `/.well-known/security.txt` disclosure policies. |
| **Breach Intelligence** | `webcmd hibp domain-check <domain>` | `Strategy.PUBLIC` | Cross-references known public breach catalogs and compromised credential indicators. |
| **Local Probe** | `webcmd localprobe whois <domain>` | `Strategy.LOCAL` | Wraps local DNS resolution, SOA hostmaster, and TCP latency probes, showing webcmd unifying browser & local CLI tools. |

---

## 🧠 Multi-Signal Correlation Rules Matrix

| Correlation Rule | Signals Cross-Referenced | Detection Logic | Surfaced Compound Finding | Severity |
|---|---|---|---|---|
| **Shadow Assets** | `crtsh.subdomains` + Active DNS resolution | Subdomain has a valid TLS certificate in CT logs, but no active A/AAAA DNS records. | `shadow_asset` | **MEDIUM** |
| **Compound Exposure** | `shodan.ports` + `hibp.domain-check` | Open sensitive service/port on host associated with known public data breach records. | `compound_exposure` | **HIGH** |
| **Supply-Chain Risk** | `headers.check` + `hibp.domain-check` | Loads 3rd-party external JavaScript origins without strict `Content-Security-Policy`. | `supply_chain_risk` | **HIGH** |
| **Email Impersonation** | `emailauth.check` + `headers.check` | Active website with missing SPF or disabled DMARC policy (`p=none`), enabling spoofed phishing emails. | `email_spoofing_exposure` | **HIGH** |
| **Weak Cryptography** | `sslabs.scan` | Deprecated TLS protocol (TLSv1.0/1.1), expiring cert (<14 days), or weak ciphers. | `weak_cryptographic_perimeter` | **HIGH / MED** |

---

## 📊 100% Explainable Scoring Model

Perimeter starts from a **100-point base score** and applies transparent, categorized deductions:

| Category | Issue Detected | Deduction |
|---|---|---|
| **HTTP Headers** | Missing Strict-Transport-Security (HSTS) | `-10 pts` |
| **HTTP Headers** | Missing Content-Security-Policy (CSP) | `-8 pts` |
| **HTTP Headers** | Missing X-Frame-Options (Clickjacking guard) | `-5 pts` |
| **Email Authentication** | Missing DMARC Policy Record | `-12 pts` |
| **Email Authentication** | Missing SPF Record | `-10 pts` |
| **Email Authentication** | Missing RFC 9116 `security.txt` | `-4 pts` |
| **TLS Configuration** | Expired Cert / Handshake Failure / Weak Cipher | `-15 to -30 pts` |
| **Attack Surface** | Exposed Database Port (Redis, Mongo, MySQL, Postgres) | `-12 to -20 pts` |
| **Threat Intelligence**| Known Historical Data Breach Catalog Match | `-15 pts` |
| **Correlated Risks** | Compound Breach + Open Port Exposure | `-15 pts` |
| **Correlated Risks** | Shadow Asset (Stale Subdomain with Valid Cert) | `-8 pts` |
| **Correlated Risks** | Email Spoofing Exposure on Active Web Presence | `-8 pts` |

**Letter Grade Thresholds:**
- `90 - 100`: **Grade A+ / A** (Low Risk)
- `75 - 89`:  **Grade B** (Elevated Risk)
- `60 - 74`:  **Grade C** (Moderate Risk)
- `40 - 59`:  **Grade D** (High Risk)
- `0 - 39`:   **Grade F** (Critical Risk)

---

## 💻 Quick Start & Running the Project

### 1. Install Dependencies
```bash
npm install
```

### 2. Start the SOC Web Dashboard
```bash
npm start
# Server starts at: http://localhost:3000
```
Open [http://localhost:3000](http://localhost:3000) in your browser.

### 3. Run via CLI Directly
```bash
# Colorized terminal report
node index.js example.com --confirm-ownership

# JSON output (for AI agent pipelines)
node index.js example.com --confirm-ownership -f json

# Global webcmd command
webcmd perimeter scan example.com --confirm-ownership
```

### 4. Run Automated Test Suite (9 Tests)
```bash
npm test
# or: node test/test_all.js
```

---

## 🎯 Curated Demo Targets Matrix

| Demo Target | Scope & Features Highlighted | Expected Score | Key Signals |
|---|---|---|---|
| **`example.com`** | **Shadow Assets & Email Spoofing** | `25/100` (Grade F) | Stale CT certs without DNS, missing SPF/DMARC, missing CSP/HSTS. |
| **`scanme.nmap.org`** | **Network Recon & Port Scanning** | `65/100` (Grade C) | Open network ports (SSH 22, HTTP 80), local TCP latency probe. |
| **`cloudflare.com`** | **Hardened Enterprise Perimeter** | `95/100` (Grade A+) | Grade A+ TLSv1.3, strict HSTS, strict DMARC (`p=reject`), DNSSEC. |
| **`github.com`** | **Headers & RFC 9116 `security.txt`** | `90/100` (Grade A) | Full defensive headers suite, RFC 9116 vulnerability disclosure verified. |
| **`adobe.com`** | **Breach Intelligence & Correlation** | `60/100` (Grade C) | HIBP breach catalog match (152M+ accounts), threat intel deduction. |
| **`canva.com`** | **Compound Breach & Multi-Signal** | `70/100` (Grade C) | High-profile breach match, third-party script origin inspection. |

---

## ⚡ 3 Interactive Judge Demos (Top Navbar)

1. **🚀 Benchmark Demo (`node demo/benchmark.js`)**
   - Side-by-side terminal & visual proof of token reduction (6,180 tokens ➔ 385 tokens, **93.8% savings**).
2. **⚡ Live Dynamic Improvisation (`node demo/improvise.js`)**
   - Detects unfamiliar signal (`DNSSEC Cryptography`), compiles and registers `webcmd dnssec check` live at runtime, and folds the result straight into the report.
3. **🛡️ Self-Healing Fault Recovery (`node demo/self_heal.js`)**
   - Injects simulated upstream 504 Timeout on `crt.sh` and 429 Rate Limit on `shodan.io`. Shows `Promise.allSettled` error isolation and graceful fallback without crashing.

---

## 🛡️ Ethics & Safety Gate

Perimeter only queries public, read-only endpoints. To prevent unauthorized scanning, scans are blocked unless:
1. The domain is in [`allowed-domains.json`](file:///c:/Users/ASUS/Desktop/BINARY_babes/allowed-domains.json), **OR**
2. The user passes the explicit `--confirm-ownership` (`-c`) flag / UI toggle.

---

## 🏆 Hackathon Judging Rubric Self-Assessment

| Criterion | Weight | Perimeter Implementation & Fit |
|---|---|---|
| **Live Reliability** | 30 | 100% public read-only zero-auth endpoints. Resilient error-isolation with `Promise.allSettled`. |
| **Real-World Usefulness** | 25 | Automates manual security recon into an explainable 0–100 posture score with actionable remediation snippets. |
| **Technical Depth & Recovery** | 20 | 7 composed adapters (`PUBLIC` + `LOCAL` strategies), explicit correlation rules, live measured 93%+ token savings, and self-healing error recovery. |
| **Creativity** | 15 | Multi-signal correlation layer discovers compound risks no individual tool can see; live dynamic adapter authoring. |
| **Demo & Storytelling** | 10 | Rich cybersecurity SOC dark dashboard, interactive judge demo triggers, and clear explore ➔ adapter ➔ heal narrative. |

---

## 📂 Project Structure

```
BINARY_babes/
├── adapters/                # The 7 webcmd leaf adapters
│   ├── crtsh.js             # CT logs subdomain enumeration & async DNS validation
│   ├── emailauth.js         # SPF, DMARC policies & RFC 9116 security.txt
│   ├── headers.js           # HTTP security headers & 3rd-party script origins
│   ├── hibp.js              # Historical data breach catalog cross-referencing
│   ├── localprobe.js        # Strategy.LOCAL DNS & TCP latency probes
│   ├── perimeter.js         # Top-level composed webcmd scan adapter
│   ├── shodan.js            # Shodan InternetDB open ports & database exposures
│   └── sslabs.js            # TLS socket probe, protocol, cipher & cert expiry
├── core/                    # Core engines
│   ├── correlation.js       # Multi-signal risk correlation engine
│   ├── orchestrator.js      # Concurrent leaf orchestrator & error isolator
│   ├── scoring.js           # 100% explainable 0-100 scoring math
│   └── telemetry.js         # Token spend & latency efficiency tracker
├── demo/                    # Interactive judge demo scripts
│   ├── benchmark.js         # Cold Exploration vs Compiled Adapter benchmark
│   ├── improvise.js         # Runtime live dynamic adapter authoring
│   └── self_heal.js         # Upstream defect simulation & self-healing
├── public/                  # Modern SOC Dark Web Dashboard
│   ├── index.html           # Semantic HTML5 UI with live radar scan animation
│   ├── styles.css           # Glassmorphism, neon risk themes, responsive layout
│   └── app.js               # Client controller, SVG gauge & demo runners
├── utils/                   # Safety, DNS & formatting utilities
│   ├── dns.js               # Async DNS query helpers
│   ├── formatters.js        # Terminal colorized report formatters
│   └── safety.js            # Allowlist & domain ownership safety gate
├── test/                    # Automated test suites
│   ├── test_all.js          # All 9 leaf adapters & orchestrator test suite
│   └── verify_server.js     # HTTP server & API endpoint verification
├── allowed-domains.json     # Local domain authorization allowlist
├── webcmd-plugin.json       # webcmd plugin manifest (v1.0.0)
├── server.js                # REST API & static web server
├── index.js                 # CLI entry point
└── package.json             # ES Module package definition & scripts
```

---

## 👥 Authors & Team

Built for the **SLAB Hackathon (webcmd × NIT Hamirpur)** — August 22, 2026.  
**Team**: `BINARY_babes` (`dheerajxv`)