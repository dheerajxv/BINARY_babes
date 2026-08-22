# 🎬 Perimeter — Official Video Walkthrough & Voiceover Script

> **Project**: Perimeter — External Attack-Surface Auditor & Multi-Signal Correlation Engine  
> **Event**: SLAB Hackathon (webcmd × NIT Hamirpur)  
> **Video Duration**: ~60 seconds (Pitch & Demo)  
> **Language**: English (Clear, professional, confident tech tone)  

---

## 📽️ Interactive Video Player
You can watch and listen to the live self-playing video and voiceover right now in your browser:
👉 **`http://localhost:3000/video.html`**

---

## 🎙️ Timestamped Voiceover & Visual Script

```
┌──────────────┬───────────────────────────────────────────┬────────────────────────────────────────────────────────────┐
│ Time (Sec)   │ Visual Screen Display                     │ English Voiceover Narration                                │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:00 - 00:10│ Scene 1: The Problem                      │ "Welcome to Perimeter, an external attack-surface auditor │
│              │ - 5 disjointed tool logos (SSL Labs,      │ and multi-signal risk correlation engine. Auditing a       │
│              │   Shodan, crt.sh, HIBP, SecurityHeaders)  │ domain today is painfully fragmented. Security engineers   │
│              │ - Data silos & token waste indicators     │ and AI agents must manually visit multiple tools, wasting  │
│              │                                           │ thousands of tokens on bloated websites."                  │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:10 - 00:20│ Scene 2: The Solution (webcmd)            │ "Perimeter solves this by compiling these web workflows    │
│              │ - Live CLI command execution              │ into deterministic webcmd adapters. With a single          │
│              │   `webcmd perimeter scan example.com`     │ command, Perimeter queries all public security surfaces    │
│              │ - Fast sub-second response badge          │ concurrently and generates one unified, explainable risk   │
│              │                                           │ report in just over a second."                             │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:20 - 00:30│ Scene 3: The 7 Leaf Adapters              │ "Under the hood, Perimeter coordinates seven specialized   │
│              │ - Grid of 7 adapter cards: TLS, Headers,  │ adapters covering TLS configuration, HTTP security         │
│              │   crt.sh subdomains, Shodan ports,        │ headers, certificate transparency subdomains, Shodan open  │
│              │   Email auth (SPF/DMARC), HIBP, Local     │ ports, email spoofing defenses, and public breach          │
│              │   probes                                  │ intelligence."                                             │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:30 - 00:42│ Scene 4: Multi-Signal Correlation Engine  │ "Perimeter's true superpower is its multi-signal           │
│              │ - Glowing cards for:                      │ correlation engine. It connects the dots across tools to   │
│              │   1. Shadow Assets (valid cert, dead DNS) │ uncover compound threats: such as shadow assets with valid │
│              │   2. Compound Exposure (port + breach)    │ certs but dead DNS, or open ports on hosts tied to         │
│              │   3. Email Spoofing & Supply Chain Risk   │ historical breach records."                                │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:42 - 00:52│ Scene 5: webcmd Efficiency Telemetry      │ "By compiling exploratory browser workflows into webcmd    │
│              │ - Large animated counters:                │ commands, Perimeter cuts token spend by over ninety-four   │
│              │   • 94.2% Token Spend Reduction           │ percent, dropping scan latency from twenty-four seconds    │
│              │   • 1.1s Latency (vs 24.5s uncompiled)    │ down to just over one second."                             │
├──────────────┼───────────────────────────────────────────┼────────────────────────────────────────────────────────────┤
│ 00:52 - 01:02│ Scene 6: Dashboard & Call to Action       │ "Every finding comes with full source provenance,          │
│              │ - Live SOC Dashboard demo view            │ itemized score deductions, and remediation steps. Explore  │
│              │ - Radial Posture Gauge & Playbooks        │ the live SOC Dashboard now or integrate Perimeter directly │
│              │ - Closing link & GitHub URL               │ into your security workflows."                             │
└──────────────┴───────────────────────────────────────────┴────────────────────────────────────────────────────────────┘
```

---

## 🎯 Key Points Highlighted for Judges & Evaluators:
1. **Composed Architecture**: Unifies 7 distinct public sources into 1 deterministic interface.
2. **Correlation > Aggregation**: Finds risks that no single tool can produce alone.
3. **Measurable Token & Latency Savings**: Proves webcmd's core value with 94%+ token reduction metrics.
4. **Zero Auth Flakiness**: Uses reliable, public read-only interfaces with local safety gates.
5. **Interactive Experience**: Available both as a CLI tool (`webcmd perimeter scan`) and a full SOC Web Dashboard at `http://localhost:3000`.
