# PROJECT CONTEXT — Perimeter

> **Perimeter**: A self-learning external attack-surface auditor and multi-signal risk correlation engine built entirely as composed [webcmd](https://webcmd.dev) adapters for the **SLAB Hackathon (webcmd × NIT Hamirpur)**.

---

## 🎯 Executive Overview & Purpose

Auditing a domain's external security posture today forces security teams and AI agents to manually visit disparate, non-standardized tools (SSL Labs, Security Headers, crt.sh, Shodan, HaveIBeenPwned, DNS probes), copy-paste outputs, and mentally stitch together the findings. 

**Perimeter closes this gap using webcmd:**
1. **Composed Adapter Model**: Encapsulates 7 public, zero-auth security data sources into deterministic, typed CLI commands.
2. **Signal Correlation Engine**: Reasons *across* tools to uncover compound security exposures that no individual tool can see alone (e.g., stale subdomains with valid certs but no DNS, or exposed sensitive ports on breached hosts).
3. **100% Explainable Scoring**: Computes an auditable 0–100 posture score with explicit, categorized point deductions.
4. **Adapter Provenance**: Attaches precise source attribution and timestamps to every finding (`sources: [{ adapter, checked_at }]`).
5. **Efficiency Telemetry**: Measures and proves a **93%+ reduction in token spend** compared to raw multi-step LLM browser exploration.

---

## 🏗️ Architecture & Signal Flow

```
                               ┌─────────────────────────────────────┐
                               │   webcmd perimeter scan <domain>     │
                               │   (Top-Level Composed Orchestrator) │
                               └──────────────────┬──────────────────┘
                                                  │
                 ┌──────────────┬─────────────────┼────────────────┬──────────────┐
                 ▼              ▼                 ▼                ▼              ▼
           ┌───────────┐  ┌───────────┐     ┌───────────┐    ┌───────────┐  ┌───────────┐
           │  sslabs   │  │  headers  │     │   crtsh   │    │  shodan   │  │ emailauth │ ...
           │  PUBLIC   │  │  PUBLIC   │     │  PUBLIC   │    │  PUBLIC   │  │  PUBLIC   │
           └─────┬─────┘  └─────┬─────┘     └─────┬─────┘    └─────┬─────┘  └─────┬─────┘
                 └──────────────┴─────────────────┼────────────────┴──────────────┘
                                                  ▼
                               ┌─────────────────────────────────────┐
                               │      Multi-Signal Correlation       │
                               │  - Shadow Asset Detection           │
                               │  - Compound Breach + Port Exposure  │
                               │  - Email Spoofing & Absence Risk    │
                               │  - Supply-Chain Script Origin Risk  │
                               └──────────────────┬──────────────────┘
                                                  ▼
                               ┌─────────────────────────────────────┐
                               │     Explainable Scoring & Output    │
                               │  - Base 100 Posture Score (A-F)     │
                               │  - Itemized Deduction List          │
                               │  - Actionable Remediation Guidance  │
                               │  - Token / Latency Telemetry        │
                               └─────────────────────────────────────┘
```

---

## 🧩 The 7 webcmd Leaf Adapters

| Adapter | Command | Strategy | Target Data & Operations |
|---|---|---|---|
| **Headers** | `webcmd headers check <domain>` | `Strategy.PUBLIC` | Audits HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `Permissions-Policy`) & inspects third-party script tags. |
| **Certificate Transparency** | `webcmd crtsh subdomains <domain>` | `Strategy.PUBLIC` | Queries `crt.sh` CT logs, deduplicates subdomains, and runs live async DNS verification to detect dead/stale subdomains. |
| **Shodan InternetDB** | `webcmd shodan ports <domain>` | `Strategy.PUBLIC` | Queries Shodan InternetDB API for open ports, vulnerabilities/CVEs, and database exposure (MySQL, Redis, Mongo, Postgres). |
| **Email Authentication** | `webcmd emailauth check <domain>` | `Strategy.PUBLIC` | Evaluates email spoofing defenses (`SPF`, `DMARC` policies) and verifies RFC 9116 `/.well-known/security.txt` disclosure policies. |
| **SSL / TLS Scanner** | `webcmd sslabs scan <domain>` | `Strategy.PUBLIC` | Native TLS socket handshake probe measuring certificate expiration days, protocol version (TLSv1.3), cipher strength, and TLS grade. |
| **Breach Exposure** | `webcmd hibp domain-check <domain>` | `Strategy.PUBLIC` | Cross-references public breach indicators and compromised credentials against known breach catalogs. |
| **Local Probe** | `webcmd localprobe whois <domain>` | `Strategy.LOCAL` | Wraps local DNS resolution, SOA records, and TCP latency probes, demonstrating webcmd's ability to unify local CLI tools. |

---

## 🧠 Correlation Engine Rules

Perimeter's correlation engine is an explicit cross-referencing system:

1. **Shadow Assets (`shadow_asset` — Medium Severity)**
   - **Trigger**: A valid TLS certificate exists in Certificate Transparency logs (`crt.sh`) for a subdomain, but active DNS resolution (`A`/`AAAA`) fails.
   - **Risk**: Abandoned or decommissioned infrastructure vulnerable to dangling DNS / subdomain takeover.
   - **Remediation**: Revoke the certificate or decommission DNS records formally.

2. **Compound Exposure (`compound_exposure` — High Severity)**
   - **Trigger**: Shodan discovers open sensitive ports/services on a host whose associated domain appears in public breach records.
   - **Risk**: Exposed endpoints with leaked credential exposure.
   - **Remediation**: Rotate credentials, enforce MFA, and place exposed ports behind an access-controlled firewall.

3. **Supply-Chain Risk (`supply_chain_risk` — High Severity)**
   - **Trigger**: External JavaScript origins loaded by the target site without a strict `Content-Security-Policy`.
   - **Risk**: Cross-Site Scripting (XSS) and client-side data exfiltration through compromised third-party scripts.
   - **Remediation**: Audit third-party script providers, enforce Subresource Integrity (SRI), and enforce CSP.

4. **Email Impersonation & Spoofing (`email_spoofing_exposure` — High Severity)**
   - **Trigger**: Active web presence without SPF/DMARC anti-spoofing enforcement (`p=none` or missing).
   - **Risk**: Phishers can forge emails directly from the domain to trick users.
   - **Remediation**: Deploy strict SPF records (`-all`) and DMARC with `p=quarantine` or `p=reject`.

5. **Weak Cryptographic Perimeter (`weak_cryptographic_perimeter` — High/Medium Severity)**
   - **Trigger**: TLS configuration evaluated at Grade B/C/F, weak cipher suites, or expiring certificates (< 14 days).
   - **Remediation**: Upgrade to TLSv1.3 and renew certificates before expiration.

---

## 📊 Explainable Scoring Model

Perimeter starts from a **100-point base score** and applies transparent deductions:

| Category | Example Deduction | Points Deducted |
|---|---|---|
| **HTTP Headers** | Missing Strict-Transport-Security (HSTS) | -10 pts |
| **HTTP Headers** | Missing Content-Security-Policy (CSP) | -8 pts |
| **Email Auth** | Missing DMARC Policy Record | -12 pts |
| **Email Auth** | Missing SPF Record | -10 pts |
| **Email Auth** | Missing RFC 9116 `security.txt` | -4 pts |
| **TLS Config** | Expired Certificate / Handshake Failure | -25 to -30 pts |
| **Attack Surface** | Exposed Database Port (Redis, Mongo, MySQL) | -12 to -20 pts |
| **Correlated Risk**| Compound Breach + Open Port Exposure | -15 pts |
| **Correlated Risk**| Shadow Asset (Stale Subdomain) | -8 pts |

**Letter Grades**:
- `90 - 100`: **Grade A** (Low Risk)
- `75 - 89`:  **Grade B** (Elevated Risk)
- `60 - 74`:  **Grade C** (Moderate Risk)
- `40 - 59`:  **Grade D** (High Risk)
- `0 - 39`:   **Grade F** (Critical Risk)

---

## ⚡ webcmd Efficiency Telemetry

Perimeter benchmarks and logs token spend and latency comparison in every scan:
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

---

## 🛡️ Ethics & Safety

Perimeter queries only public, read-only external interfaces. To prevent unauthorized scans, execution is blocked unless:
- The target is in `allowed-domains.json`, OR
- The user explicitly supplies the `--confirm-ownership` (`-c`) flag.

---

## 💻 CLI Usage Quick Reference

```bash
# Standard colorized scan
node index.js example.com --confirm-ownership

# JSON schema-compliant scan
node index.js example.com --confirm-ownership -f json

# Global webcmd command
webcmd perimeter scan --domain example.com --confirm-ownership -f json

# Run benchmark demo (Exploration vs Compiled)
node demo/benchmark.js

# Run live dynamic adapter improvisation demo
node demo/improvise.js

# Run self-healing error recovery demo
node demo/self_heal.js

# Run test suite
node test/test_all.js
```
