# Perimeter — Building Chunks & Implementation Roadmap

> **Perimeter**: A self-learning external attack-surface auditor that correlates signals across sites — built entirely as composed [webcmd](https://webcmd.dev) adapters for the SLAB Hackathon.

---

## 🏗️ Architectural Overview & webcmd Conventions

Perimeter runs as a master orchestrator (`webcmd perimeter scan <domain>`) coordinating seven specialized leaf adapters, a correlation engine, an explainable scoring algorithm, and a telemetry module measuring token & execution savings.

```
                  ┌─────────────────────────────────────┐
                  │   webcmd perimeter scan <domain>     │
                  │   (Top-Level Composed Orchestrator) │
                  └──────────────────┬──────────────────┘
                                     │
         ┌──────────────┬────────────┼────────────┬──────────────┐
         ▼              ▼            ▼            ▼              ▼
   ┌───────────┐  ┌───────────┐┌───────────┐┌───────────┐  ┌───────────┐
   │  sslabs   │  │  headers  ││   crtsh   ││  shodan   │  │ emailauth │ ...
   │  PUBLIC   │  │  PUBLIC   ││  PUBLIC   ││  PUBLIC   │  │  PUBLIC   │
   └─────┬─────┘  └─────┬─────┘└─────┬─────┘└─────┬─────┘└─────┬─────┘
         └──────────────┴────────────┼────────────┴──────────────┘
                                     ▼
                  ┌─────────────────────────────────────┐
                  │         Correlation Engine          │
                  │  - Cross-references signals         │
                  │  - Flags compound & shadow risks    │
                  │  - Calculates explainable score     │
                  │  - Tracks adapter provenance        │
                  │  - Telemetry (tokens & latency)     │
                  └─────────────────────────────────────┘
```

---

## 📋 Chunks Breakdown & Development Checklist

### 📦 Chunk 1: Scaffolding, Core Layout & Shared Utilities
- [x] **1.1 Project Initialization & Package Setup**
  - ESM Node module (`package.json`, dependencies, scripts).
  - Directory layout (`adapters/`, `core/`, `utils/`, `demo/`, `test/`).
- [x] **1.2 Safety & Ethics Gate** (`utils/safety.js`)
  - Ownership validation check (`--confirm-ownership` flag / local `allowed-domains.json`).
  - Enforces permission guardrails with clean guidance messages.
- [x] **1.3 DNS & Network Resolution Helpers** (`utils/dns.js`)
  - Asynchronous DNS resolution (`A`, `AAAA`, `TXT`, `MX`, `NS`, `SOA`).
  - Timeout and connection protection.

---

### 📦 Chunk 2: Leaf webcmd Adapters Implementation
- [x] **2.1 Security Headers Adapter** (`adapters/headers.js`)
  - Command: `webcmd headers check <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Checks CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy + external script origins.
- [x] **2.2 Certificate Transparency Adapter** (`adapters/crtsh.js`)
  - Command: `webcmd crtsh subdomains <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Queries `crt.sh` JSON endpoint, deduplicates subdomains, checks active A/AAAA DNS records to detect shadow assets.
- [x] **2.3 Shodan InternetDB Adapter** (`adapters/shodan.js`)
  - Command: `webcmd shodan ports <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Queries Shodan InternetDB API for open ports, vulnerabilities/CVEs, and database/sensitive exposures.
- [x] **2.4 Email Auth & security.txt Adapter** (`adapters/emailauth.js`)
  - Command: `webcmd emailauth check <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Checks DMARC (`_dmarc.domain`), SPF (`v=spf1`), and `/.well-known/security.txt` (RFC 9116).
- [x] **2.5 SSL/TLS Scanner Adapter** (`adapters/sslabs.js`)
  - Command: `webcmd sslabs scan <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Probes TLS handshake, certificate validity, expiration days, protocol version, cipher strength, and TLS grade.
- [x] **2.6 Breach Exposure Adapter** (`adapters/hibp.js`)
  - Command: `webcmd hibp domain-check <domain>`
  - Strategy: `Strategy.PUBLIC`
  - Public breach index lookups & domain exposure data.
- [x] **2.7 Local Probe Adapter** (`adapters/localprobe.js`)
  - Command: `webcmd localprobe whois <domain>`
  - Strategy: `Strategy.LOCAL`
  - Implements `Strategy.LOCAL` demonstrating webcmd unifying local binaries/probes.

---

### 📦 Chunk 3: Correlation Engine & Explainable Scoring
- [x] **3.1 Correlation Rule 1: Shadow Assets** (`core/correlation.js`)
  - Cert exists in `crt.sh` logs for subdomain without active A/AAAA DNS records.
- [x] **3.2 Correlation Rule 2: Compound Exposure** (`core/correlation.js`)
  - Open sensitive ports on a host whose domain appears in breach records.
- [x] **3.3 Correlation Rule 3: Absence & Spoofing Risk** (`core/correlation.js`)
  - Public active web presence without SPF/DMARC email protection.
- [x] **3.4 Correlation Rule 4: Third-Party Supply Chain Risk** (`core/correlation.js`)
  - External third-party script origins loaded without CSP enforcement.
- [x] **3.5 Provenance Attribution**
  - Attaches `{ adapter, checked_at }` metadata to each correlated finding.
- [x] **3.6 Explainable Scoring Algorithm** (`core/scoring.js`)
  - 100-point base score with itemized, categorized deductions.

---

### 📦 Chunk 4: Orchestrator, CLI Integration & Telemetry
- [x] **4.1 Orchestrator Engine** (`core/orchestrator.js`)
  - Concurrently executes leaf adapters with error isolation (`Promise.allSettled`).
- [x] **4.2 Token & Latency Telemetry** (`core/telemetry.js`)
  - Measures latency and token spend (Exploration vs. Compiled command comparison).
- [x] **4.3 Master `perimeter` CLI Command** (`adapters/perimeter.js` & `index.js`)
  - Command: `webcmd perimeter scan <domain> [--confirm-ownership] [-f json|table]`
  - Emits formatted JSON matching the README specification.

---

### 📦 Chunk 5: Hackathon Demo Scenarios & Self-Healing
- [x] **5.1 Exploration vs. Compiled Benchmark Demo Script** (`demo/benchmark.js`)
  - Demonstrates 90%+ token reduction and dramatic latency improvements.
- [x] **5.2 Live Adapter Improvisation Showcase** (`demo/improvise.js`)
  - Demonstrates live authoring and folding a new DNSSEC adapter at runtime into the composite report.
- [x] **5.3 Self-Healing & Fallback Simulation** (`demo/self_heal.js`)
  - Demonstrates resilient error recovery from upstream provider degradation.

---

### 📦 Chunk 6: Verification, Testing & Plugin Registration
- [x] **6.1 Local Adapter Linking & Registration**
  - Configured `webcmd-plugin.json` and linked adapters with global `webcmd` runtime.
- [x] **6.2 End-to-End Test Suite** (`test/test_all.js`)
  - 9 automated test suites verifying all adapters, safety gates, correlation rules, scoring, and telemetry with 100% pass rate.
- [x] **6.3 Visual Terminal & JSON Formatters** (`utils/formatters.js`)
  - Rich colorized terminal tables and schema-compliant JSON outputs.
