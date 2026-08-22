# FRONTEND CONTEXT & SPECIFICATION — Perimeter UI

> **Perimeter**: A self-learning external attack-surface auditor and multi-signal risk correlation engine built as composed [webcmd](https://webcmd.dev) adapters.

This document is the complete developer specification for building the **Perimeter Web Dashboard / Frontend**. It contains UI/UX design guidelines, component hierarchy, JSON data contracts, mock datasets, and interaction states.

---

## 🎨 1. Design Aesthetics & Visual Identity

### Theme & SOC Aesthetic
- **Color Palette**: Dark cybersecurity SOC theme with high-contrast accent highlights.
  - Background: `#0B0F19` (Deep Obsidian) / Surface: `#111827` / Border: `#1F2937`
  - Primary Accent: `#38BDF8` (Electric Sky Blue) / `#818CF8` (Indigo)
  - Critical / High Risk: `#EF4444` (Crimson Neon)
  - Medium Risk: `#F59E0B` (Amber Flame)
  - Low Risk / Safe: `#10B981` (Emerald Green)
- **Visual Features**: Glassmorphism cards (`backdrop-blur-md bg-opacity-70`), glowing neon border indicators for high-severity findings, animated scan radar/pulse effects during audit runs.

---

## 📐 2. Key Views & Component Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│  [Header] 🛡️ PERIMETER | SLAB Hackathon  [webcmd adapter v1.0] [Theme] │
├────────────────────────────────────────────────────────────────────────┤
│  [Hero / Scan Input Bar]                                               │
│  [ 🔍 Enter domain: example.com          ] [⚡ Audit Scan]            │
│  [✓ Confirm Ownership]  Quick chips: (example.com) (scanme.nmap.org)   │
├────────────────────────────────────────────────────────────────────────┤
│  ┌───────────────────────┐ ┌─────────────────────────────────────────┐│
│  │   Radial Risk Gauge   │ │       webcmd Efficiency Telemetry       ││
│  │      Score: 25/100    │ │  Token Savings: 94.2% (6.2k ➔ 380)      ││
│  │   Grade F (Critical)  │ │  Latency: 1.1s (vs 24.5s uncompiled)    ││
│  └───────────────────────┘ └─────────────────────────────────────────┘│
├────────────────────────────────────────────────────────────────────────┤
│  ▶ CORRELATED COMPOUND FINDINGS (Multi-Signal Cross-Referencing)       │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │ [HIGH] Compound Exposure: Shodan Ports + HIBP Breach Match        │ │
│  │ [MEDIUM] Shadow Asset: Valid CT cert on crt.sh without active DNS │ │
│  │ [HIGH] Email Spoofing: Active site without SPF/DMARC protection   │ │
│  └───────────────────────────────────────────────────────────────────┘ │
├────────────────────────────────────────────────────────────────────────┤
│  ▶ 7-ADAPTER DEEP-DIVE GRID                                           │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐  │
│  │ 🔒 TLS/SSL   │ │ 🛡️ Headers   │ │ 🌐 Subdomains│ │ 🔌 Shodan    │  │
│  │ Grade: A+    │ │ 6 Missing    │ │ 1 Stale (CT) │ │ 0 Open Ports │  │
│  ├──────────────┤ ├──────────────┤ ├──────────────┤ ├──────────────┤  │
│  │ ✉️ Email Auth│ │ 🔓 HIBP Leaks│ │ 💻 LocalProbe│ │ ⚡ Improvise │  │
│  │ No DMARC/SPF │ │ Clean (0)    │ │ Latency 21ms │ │ Live DNSSEC  │  │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘  │
├────────────────────────────────────────────────────────────────────────┤
│  ▶ EXPLAINABLE SCORE DEDUCTION BREAKDOWN (Itemized Point Breakdown)    │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 🔌 3. JSON Data Contract (Backend Output Schema)

The backend (`runPerimeterScan(domain, options)`) returns the following structured JSON:

```typescript
interface PerimeterReport {
  domain: string;
  risk_score: number;        // 0 to 100
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  risk_level: 'Low Risk' | 'Elevated Risk' | 'Moderate Risk' | 'High Risk' | 'Critical Risk';
  
  // Explainable deductions
  score_breakdown: Array<{
    issue: string;
    deduction: number;
    category: 'HTTP Headers' | 'Email Authentication' | 'TLS Configuration' | 'Attack Surface' | 'Threat Intelligence' | 'Correlated Risks';
  }>;

  // The hero innovation: Cross-referenced compound findings
  correlated_findings: Array<{
    type: 'shadow_asset' | 'compound_exposure' | 'supply_chain_risk' | 'email_spoofing_exposure' | 'weak_cryptographic_perimeter';
    severity: 'critical' | 'high' | 'medium' | 'low';
    detail: string;
    remediation: string;
    sources: Array<{
      adapter: string;
      checked_at: string;
    }>;
  }>;

  // Individual adapter leaf outputs
  raw: {
    tls: {
      grade: string;
      protocol: string;
      days_remaining: number | null;
      issues: string[];
    };
    headers: {
      missing: string[];
      present: string[];
      external_scripts: string[];
    };
    subdomains: {
      count: number;
      active: number;
      stale: number;
    };
    ports: {
      open_ports: number[];
      sensitive: Array<{
        port: number;
        service: string;
        severity: string;
        risk: string;
      }>;
    };
    email_auth: {
      spf_present: boolean;
      dmarc_present: boolean;
      dmarc_policy: string;
      security_txt: boolean;
    };
    breach_exposure: {
      found: boolean;
      count: number;
    };
    local_probe: {
      latency_ms: number;
      nameservers: string[];
    };
  };

  // webcmd efficiency benchmarking
  telemetry: {
    run_type: 'compiled';
    tokens_used: number;
    duration_ms: number;
    comparison_to_first_run: {
      tokens_used: number;
      duration_ms: number;
      reduction_pct: number;
      latency_reduction_pct: number;
    };
  };

  generated_at: string;
}
```

---

## 🛠️ 4. Recommended UI Component Features

### 1. Hero Search & Audit Trigger
- Input box with auto-focus and validation.
- Toggle switch: `--confirm-ownership` (Must be checked or domain must be in allowlist).
- Scan button with spinning loader / pulse radar state during active queries.

### 2. Posture Score & Telemetry Widget
- **Radial Progress Ring**: Dynamic color interpolation (Green `#10B981` at 90+, Amber `#F59E0B` at 60+, Red `#EF4444` below 50).
- **Token Savings Card**: Highlighting `94% Token Reduction` with badge: *"Powered by Compiled webcmd Adapters"*.

### 3. Correlated Findings Feed
- Prominently placed directly beneath the score.
- Badges indicating severity (`CRITICAL`, `HIGH`, `MEDIUM`).
- Expandable accordion displaying:
  - **Why this is a compound risk** (cross-tool explanation).
  - **Actionable Remediation** button / copyable snippet.
  - **Data Provenance Badges** (`crtsh.subdomains` + `shodan.ports` with timestamps).

### 4. 7-Adapter Deep Dive Cards
- **TLS Card**: Protocol version badge (TLSv1.3), Certificate expiry countdown gauge.
- **Security Headers Card**: Grid of pills (`CSP`, `HSTS`, `X-Frame-Options`) color-coded Red (missing) / Green (present).
- **Subdomains Card**: Count of total vs stale CT log subdomains.
- **Shodan Card**: Open port badges with service labels.
- **Email Auth Card**: SPF & DMARC indicators, `security.txt` verification link.
- **HIBP Card**: Historical breach counter.
- **Local Probe Card**: Ping latency meter & DNS nameservers.

### 5. Interactive Demo Mode Tabs
Add 3 instant-run buttons in the top navbar for the hackathon judges:
- 🚀 **Run Benchmark Demo**: Shows Exploration vs Compiled execution side-by-side.
- ⚡ **Live Improvisation**: Simulates authoring a new DNSSEC adapter on the fly.
- 🛡️ **Self-Healing Simulation**: Triggers simulated upstream rate-limiting with graceful recovery.

---

## 🧪 5. Sample Mock Data for Instant Frontend Prototyping

Your frontend partner can use this exact mock JSON to build and preview the UI immediately:

```json
{
  "domain": "example.com",
  "risk_score": 25,
  "grade": "F",
  "risk_level": "Critical Risk",
  "score_breakdown": [
    { "issue": "Missing Strict-Transport-Security header", "deduction": 10, "category": "HTTP Headers" },
    { "issue": "Missing Content-Security-Policy header", "deduction": 8, "category": "HTTP Headers" },
    { "issue": "Missing X-Frame-Options header", "deduction": 5, "category": "HTTP Headers" },
    { "issue": "Missing DMARC policy record (_dmarc.example.com)", "deduction": 12, "category": "Email Authentication" },
    { "issue": "Missing SPF record", "deduction": 10, "category": "Email Authentication" },
    { "issue": "Compound: shadow asset (medium)", "deduction": 8, "category": "Correlated Risks" },
    { "issue": "Compound: email spoofing exposure (high)", "deduction": 8, "category": "Correlated Risks" }
  ],
  "correlated_findings": [
    {
      "type": "shadow_asset",
      "severity": "medium",
      "detail": "example.com has a valid certificate in Certificate Transparency logs but no active A/AAAA DNS records — likely forgotten infrastructure vulnerable to takeover",
      "remediation": "Revoke the certificate or restore/decommission the subdomain DNS and certificates formally",
      "sources": [
        { "adapter": "crtsh.subdomains", "checked_at": "2026-08-22T10:58:06.819Z" }
      ]
    },
    {
      "type": "email_spoofing_exposure",
      "severity": "high",
      "detail": "Domain hosts an active web presence but lacks email authentication protection (SPF, DMARC), enabling malicious actors to forge spoofed emails",
      "remediation": "Publish strict SPF records and deploy a DMARC policy with p=quarantine or p=reject enforcement",
      "sources": [
        { "adapter": "emailauth.check", "checked_at": "2026-08-22T10:58:06.819Z" }
      ]
    }
  ],
  "raw": {
    "tls": { "grade": "A+", "protocol": "TLSv1.3", "days_remaining": 66, "issues": [] },
    "headers": {
      "missing": ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"],
      "present": [],
      "external_scripts": []
    },
    "subdomains": { "count": 1, "active": 0, "stale": 1 },
    "ports": { "open_ports": [], "sensitive": [] },
    "email_auth": { "spf_present": false, "dmarc_present": false, "dmarc_policy": "none", "security_txt": false },
    "breach_exposure": { "found": false, "count": 0 },
    "local_probe": { "latency_ms": 21, "nameservers": ["a.iana-servers.net", "b.iana-servers.net"] }
  },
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
  },
  "generated_at": "2026-08-22T10:58:06.819Z"
}
```

---

## 🚀 6. Backend Integration Options

- **Node.js Express / Fastify / Next.js API route**:
  ```javascript
  import { runPerimeterScan } from './core/orchestrator.js';

  app.get('/api/scan', async (req, res) => {
    const domain = req.query.domain;
    const confirm = req.query.confirm === 'true';
    const report = await runPerimeterScan(domain, { confirmOwnership: confirm });
    res.json(report);
  });
  ```
- **Direct CLI Subprocess**:
  ```bash
  node index.js <domain> --confirm-ownership -f json
  ```
