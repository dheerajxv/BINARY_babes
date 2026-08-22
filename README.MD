# Perimeter

**A self-learning external attack-surface auditor that correlates signals across sites — built entirely as composed [webcmd](https://webcmd.dev) adapters.**

Built for the SLAB Hackathon (webcmd × NIT Hamirpur), Aug 22, 2026.

---

## The Problem

Auditing a domain's external security posture today means manually visiting several different tools, reading their UIs, and mentally stitching the results together:

- SSL Labs (TLS/cert grade)
- securityheaders.com (missing HTTP security headers)
- crt.sh (certificate-transparency subdomain enumeration)
- Shodan InternetDB (exposed services/ports)
- HaveIBeenPwned domain search (breach exposure)

None of these expose a clean, agent-friendly API for the data an agent actually needs. That's the exact gap webcmd is designed to close: explore a site once, capture what was learned, and turn it into a deterministic, reusable command.

But stitching five JSON blobs side by side is just aggregation — any script can do that. Perimeter's actual job is to **reason across** what those five tools return and surface compound risks that only show up when you connect them.

## What Perimeter Does

Give it a domain. Get back one structured, explainable risk report.

```bash
webcmd perimeter scan example.com
```

```json
{
  "domain": "example.com",
  "risk_score": 62,
  "score_breakdown": [
    { "issue": "Missing Content-Security-Policy header", "deduction": 8 },
    { "issue": "Missing Strict-Transport-Security header", "deduction": 10 },
    { "issue": "TLS grade B (weak cipher suite)", "deduction": 12 },
    { "issue": "Compound: stale subdomain with valid cert, no active DNS", "deduction": 8 }
  ],
  "correlated_findings": [
    {
      "type": "shadow_asset",
      "detail": "old.example.com has a valid cert from crt.sh but no A/AAAA record — likely forgotten infrastructure",
      "severity": "medium",
      "remediation": "Revoke the certificate or restore/decommission the subdomain formally"
    },
    {
      "type": "compound_exposure",
      "detail": "api.example.com has an open port (Shodan) and a related email domain in a breach record (HIBP)",
      "severity": "high",
      "remediation": "Rotate credentials tied to this endpoint and restrict port exposure"
    }
  ],
  "raw": {
    "tls": { "grade": "B", "issues": ["weak_cipher_suite"] },
    "headers": { "missing": ["Content-Security-Policy", "Strict-Transport-Security"] },
    "subdomains": { "count": 14, "new_since_last_scan": 2 },
    "breach_exposure": { "found": false }
  },
  "generated_at": "2026-08-22T13:40:00Z"
}
```

The `correlated_findings` block is the part a plain aggregator can't produce — it only exists because Perimeter looks across adapters, not just within one.

Every finding also carries provenance — which adapter produced it and when — so the report reads as "here's exactly where this came from," not "trust me":

```json
{
  "type": "compound_exposure",
  "detail": "api.example.com has an open port (Shodan) and a related email domain in a breach record (HIBP)",
  "severity": "high",
  "remediation": "Rotate credentials tied to this endpoint and restrict port exposure",
  "sources": [
    { "adapter": "shodan.ports", "checked_at": "2026-08-22T13:38:10Z" },
    { "adapter": "hibp.domain-check", "checked_at": "2026-08-22T13:39:02Z" }
  ]
}
```

## Proving the webcmd Value Proposition

webcmd's core claim is that promoting an explored workflow into a compiled command cuts token spend dramatically. Perimeter doesn't just rely on that — it **measures and reports it**:

```json
{
  "run_type": "compiled",
  "tokens_used": 412,
  "duration_ms": 1840,
  "comparison_to_first_run": { "tokens_used": 6180, "duration_ms": 24500, "reduction_pct": 93.3 }
}
```

The first scan against a never-seen domain logs its exploration cost. Every subsequent scan against a new domain, using the same compiled command, logs its cost too — and the report shows the delta side by side. This turns webcmd's headline claim from something we assert into something the demo proves with our own numbers.

## Correlation Rules

The correlation layer isn't a black box — each rule is an explicit cross-reference:

| Rule | Inputs | Logic | Flags as |
|---|---|---|---|
| Shadow asset | crt.sh subdomains + DNS resolution | Cert exists for a subdomain with no resolving A/AAAA record | `shadow_asset` (medium) |
| Compound exposure | Shodan open ports + HIBP breach match | Exposed service on a host whose associated domain also appears in a breach record | `compound_exposure` (high) |
| Supply-chain risk | Third-party JS included on the domain + HIBP breach match | A loaded third-party script's origin domain appears in a breach record | `supply_chain_risk` (high) |

New rules are added the same way — pick two adapters, define the join condition, define the severity. This keeps "innovation" auditable rather than asserted.

## Architecture

Perimeter is not one script — it's five webcmd adapters plus a correlation and scoring layer on top.

| Adapter | Command | Strategy | What it returns |
|---|---|---|---|
| SSL Labs | `webcmd sslabs scan <domain>` | PUBLIC | TLS grade, cert chain issues |
| Security Headers | `webcmd headers check <domain>` | PUBLIC | Missing/misconfigured security headers |
| crt.sh | `webcmd crtsh subdomains <domain>` | PUBLIC / INTERCEPT | Subdomains from certificate transparency logs |
| Shodan InternetDB | `webcmd shodan ports <domain>` | PUBLIC | Exposed ports/services |
| HIBP | `webcmd hibp domain-check <domain>` | PUBLIC | Known breach exposure |
| Email Auth | `webcmd emailauth check <domain>` | PUBLIC | DMARC/SPF/DKIM presence, `security.txt` (RFC 9116) |
| Local Probe | `webcmd localprobe whois <domain>` | LOCAL | Wraps local `whois`/port-probe binaries, unified under the same interface |
| **Perimeter (this project)** | `webcmd perimeter scan <domain>` | orchestrates + correlates | Unified, explainable risk report |

The Email Auth adapter matters more than it looks: TLS grade and headers check what's *wrong and visible*, but missing DMARC/SPF/DKIM is what's *absent* — and absence of email-spoofing protection is a far more common real-world attack vector than a weak cipher suite. The Local Probe adapter is included specifically to show webcmd unifying browser-only sites and local CLI tools (its LOCAL strategy) under one command interface, not just wrapping browsers.

```
                ┌──────────────┐
   domain  ───▶ │  Orchestrator │
                └───────┬──────┘
         ┌───────┬──────┼──────┬────────┐
         ▼       ▼      ▼      ▼        ▼
      sslabs  headers  crtsh  shodan   hibp
         │       │      │      │        │
         └───────┴──┬───┴──────┴────────┘
                     ▼
            Correlation Engine
        (cross-references findings,
         flags compound risks)
                     ▼
            Explainable Score +
            Remediation Report
```

## Why webcmd, specifically

This project is as much a demonstration of webcmd's model as it is a security tool:

1. **Explore** — a webcmd browser session hits each target site cold and captures a sitemap: observed pages, actions, and any underlying API calls hiding behind the UI.
2. **Author** — once a workflow is understood, an adapter is authored with named inputs and stable structured output, so future runs don't re-reason from scratch.
3. **Compose** — Perimeter's top-level command calls the five adapters and merges + correlates their output, showing webcmd adapters aren't just single-site scripts, they're composable building blocks.
4. **Heal** — if a target site changes its UI mid-run, the adapter re-explores just the broken step and repairs itself instead of failing outright.
5. **Improvise** — Perimeter deliberately leaves one signal (e.g., a paste-site leak check) without a pre-built adapter, so the demo can show webcmd authoring a brand-new adapter live, on an unfamiliar site, and folding the result straight into the report.

## Demo Script

1. Run `webcmd perimeter scan` against a fresh, never-seen domain — show the slower first pass (agent visibly exploring pages), and log the token/time cost.
2. Run it again against a second domain — show the fast, compiled-command path, and put the token/time comparison side by side with step 1. This is the moment that proves webcmd's own headline claim with real numbers, not an assertion.
3. Point at a `correlated_findings` entry and its `sources` provenance, and explain why no single tool in the stack could have produced it alone.
4. Trigger the live, unrehearsed step: ask the agent to check one more signal it has no adapter for yet, and watch it author one on the spot. *(Rehearse this beforehand — have a fallback line ready if it doesn't cooperate live.)*
5. Break one existing adapter on purpose (or use a domain that trips an edge case) — show the healing/recovery flow live.
6. Close on the final unified, explainable report and score.

## Stretch Goals

- **Watch mode** — `webcmd perimeter scan example.com --watch daily` re-runs the compiled command on a schedule and diffs output over time (new subdomain, dropped TLS grade, cert nearing expiry).
- **Peer benchmarking** — auto-run the scan against 2–3 comparable domains for context ("you're a B, peers average A-").
- **Publish as a webcmd plugin** (`webcmd plugin install perimeter`) so the adapter set survives past the hackathon and is reusable by other teams.

## Ethics & Safety

- All data sources are public, read-only lookups — no scanning of systems the team doesn't own or lack permission to query.
- No credentials, payments, or write actions are involved — Perimeter performs no sensitive actions, so no human-approval gate is required for its core flow.
- Demo domains used live are ones the team owns or has explicit permission to query.
- **Enforced, not just stated:** `webcmd perimeter scan <domain>` refuses to run unless the domain is on a local allow-list or the caller passes an explicit `--confirm-ownership` flag. This is a code-level check, not a policy note — the tool cannot be pointed at an arbitrary third-party domain without that step.

## Judging Rubric Self-Assessment

| Criterion | Weight | Fit |
|---|---|---|
| Live reliability | 30 | Public read-only endpoints, no auth flakiness |
| Real-world usefulness | 25 | Real recon task security teams do manually today, with actionable remediation output |
| Technical depth & recovery | 20 | Adapter composition (browser + LOCAL strategies), explicit correlation rules, live adapter-authoring, measured token/time savings, and self-healing demo |
| Creativity | 15 | Correlation layer surfaces risks no single source shows; absence-detection adapter; live improvised adapter authoring |
| Demo & storytelling | 10 | Demo script mirrors webcmd's own explore→adapter→heal narrative, ends on an unscripted moment |

## Team

Built solo/team at SLAB Hackathon — NIT Hamirpur, Aug 22, 2026.

## Status

🚧 Hackathon build in progress.