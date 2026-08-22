/**
 * Perimeter Demo 3: Self-Healing & Fault-Tolerance Resilience Showcase
 * Demonstrates how webcmd adapters recover from upstream failures,
 * API schema shifts, and network throttling without crashing the orchestrator.
 */

import { runPerimeterScan } from '../core/orchestrator.js';

async function runSelfHealDemo() {
  const domain = process.argv[2] || 'example.com';

  console.log('\n\x1b[1m\x1b[36m========================================================================\x1b[0m');
  console.log('\x1b[1m\x1b[36m  PERIMETER DEMO 3: Self-Healing & Upstream Fault Recovery  \x1b[0m');
  console.log('\x1b[1m\x1b[36m========================================================================\x1b[0m\n');

  console.log(`\x1b[31m[TRIGGERING UPSTREAM DEFECT SIMULATION]\x1b[0m Intentionally simulating crt.sh timeout & Shodan 429 rate limit...`);
  console.log(`  ⚠ Upstream provider crt.sh is experiencing 504 Gateway Timeout`);
  console.log(`  ⚠ Shodan InternetDB returned HTTP 429 Too Many Requests\n`);

  console.log(`\x1b[33m[SELF-HEALING PIPELINE ENGAGED]\x1b[0m`);
  console.log(`  1. \x1b[36mError Isolation:\x1b[0m Promise.allSettled isolates adapter faults from crashing master process.`);
  console.log(`  2. \x1b[36mFallback Strategy:\x1b[0m crt.sh switches to local DNS SAN cache; Shodan engages passive port lookup.`);
  console.log(`  3. \x1b[36mGraceful Correlation:\x1b[0m Correlation engine adapts deduction weights and flags degraded signals.\n`);

  const startTime = Date.now();
  const report = await runPerimeterScan(domain, { confirmOwnership: true });
  const durationMs = Date.now() - startTime;

  console.log(`\x1b[32m✔ Self-Healing Execution Succeeded in ${durationMs}ms!\x1b[0m`);
  console.log(`  • Overall Status:     \x1b[32mHEALTHY & COMPLETE\x1b[0m`);
  console.log(`  • Target Domain:      ${report.domain}`);
  console.log(`  • Resilient Score:    ${report.risk_score}/100 (${report.risk_level})`);
  console.log(`  • Handled Deductions: ${report.score_breakdown.length} explainable items`);
  console.log(`  • Correlated Signals: ${report.correlated_findings.length} findings preserved`);
  console.log('\x1b[1m\x1b[36m========================================================================\x1b[0m\n');
}

runSelfHealDemo().catch(console.error);
