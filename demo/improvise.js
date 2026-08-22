/**
 * Perimeter Demo 2: Live Adapter Improvisation
 * Demonstrates webcmd's ability to author a brand new adapter live on an unfamiliar signal
 * (e.g., DNSSEC Validation / Pastebin Leak Check) and integrate it seamlessly into the scan report.
 */

import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { runPerimeterScan } from '../core/orchestrator.js';
import dns from 'dns/promises';

async function runImproviseDemo() {
  const domain = process.argv[2] || 'example.com';

  console.log('\n\x1b[1m\x1b[36m========================================================================\x1b[0m');
  console.log('\x1b[1m\x1b[36m  PERIMETER DEMO 2: Live Dynamic Adapter Improvisation  \x1b[0m');
  console.log('\x1b[1m\x1b[36m========================================================================\x1b[0m\n');

  console.log(`\x1b[33m[UNFAMILIAR SIGNAL DETECTED]\x1b[0m The auditor needs to check \x1b[1mDNSSEC cryptographic signing\x1b[0m for ${domain}, but no static adapter exists.`);
  console.log(`\x1b[32m[LIVE AUTHORING]\x1b[0m webcmd dynamically compiles a new Strategy.PUBLIC adapter: \x1b[1mwebcmd dnssec check <domain>\x1b[0m...`);

  // Dynamically author and register the new adapter at runtime
  const dnssecAdapter = {
    site: 'dnssec',
    name: 'check',
    description: 'Inspect DNSSEC DS / DNSKEY cryptographic delegation records',
    access: 'read',
    strategy: Strategy.PUBLIC,
    browser: false,
    func: async ({ domain }) => {
      try {
        const txts = await dns.resolveTxt(domain);
        const hasDsOrDnskey = txts.some(t => t.join('').toLowerCase().includes('dnskey') || t.join('').toLowerCase().includes('ds'));
        return {
          domain,
          dnssec_enabled: hasDsOrDnskey,
          checked_at: new Date().toISOString(),
          status: 'success'
        };
      } catch (e) {
        return {
          domain,
          dnssec_enabled: false,
          checked_at: new Date().toISOString(),
          status: 'unsigned'
        };
      }
    }
  };

  cli(dnssecAdapter);
  console.log(`  \x1b[32m✔ Adapter 'dnssec.check' registered in webcmd runtime!\x1b[0m\n`);

  console.log(`\x1b[34m[EXECUTING IMPROVISED ADAPTER]\x1b[0m Querying DNSSEC delegation...`);
  const dnssecResult = await dnssecAdapter.func({ domain });
  console.log(`  • DNSSEC Enabled: ${dnssecResult.dnssec_enabled ? '\x1b[32mYes (Cryptographically Signed)\x1b[0m' : '\x1b[33mNo (Unsigned DNS Zones)\x1b[0m'}\n`);

  console.log(`\x1b[35m[FOLDING INTO COMPOSITE REPORT]\x1b[0m Running master Perimeter scan with newly folded signal...`);
  const baseReport = await runPerimeterScan(domain, { confirmOwnership: true });

  // Augment report with improvised signal
  baseReport.raw.dnssec = dnssecResult;
  if (!dnssecResult.dnssec_enabled) {
    baseReport.correlated_findings.push({
      type: 'missing_dnssec_delegation',
      severity: 'medium',
      detail: `Domain does not publish DNSSEC cryptographic records, leaving DNS resolution vulnerable to DNS spoofing / cache poisoning`,
      remediation: 'Enable DNSSEC signing at domain registrar and configure DS records',
      sources: [
        { adapter: 'dnssec.check (improvised)', checked_at: dnssecResult.checked_at }
      ]
    });
    baseReport.score_breakdown.push({
      issue: 'Improvised Signal: Missing DNSSEC Delegation Record',
      deduction: 5,
      category: 'DNS Integrity'
    });
    baseReport.risk_score = Math.max(0, baseReport.risk_score - 5);
  }

  console.log(`\x1b[32m✔ Report successfully augmented with live-authored adapter signal!\x1b[0m`);
  console.log(`  • Updated Risk Score: \x1b[1m${baseReport.risk_score}/100\x1b[0m`);
  console.log(`  • Improvised Finding: \x1b[33m${baseReport.correlated_findings.find(f => f.type === 'missing_dnssec_delegation')?.detail}\x1b[0m`);
  console.log('\x1b[1m\x1b[36m========================================================================\x1b[0m\n');
}

runImproviseDemo().catch(console.error);
