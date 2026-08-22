import assert from 'assert';
import { checkHeaders } from '../adapters/headers.js';
import { fetchCrtShSubdomains } from '../adapters/crtsh.js';
import { fetchShodanInternetDB } from '../adapters/shodan.js';
import { checkEmailAuth } from '../adapters/emailauth.js';
import { probeTls } from '../adapters/sslabs.js';
import { checkBreachExposure } from '../adapters/hibp.js';
import { performLocalProbe } from '../adapters/localprobe.js';
import { runPerimeterScan } from '../core/orchestrator.js';
import { verifyDomainAuthorization } from '../utils/safety.js';

async function runTests() {
  console.log('\n\x1b[1m\x1b[36m========================================================================\x1b[0m');
  console.log('\x1b[1m\x1b[36m  PERIMETER TEST SUITE — Verifying All webcmd Adapters & Orchestrator   \x1b[0m');
  console.log('\x1b[1m\x1b[36m========================================================================\x1b[0m\n');

  // Test 1: Safety Authorization
  console.log('1. Testing Safety & Authorization Gate...');
  const unauthorized = verifyDomainAuthorization('evil-target.com', {});
  assert.strictEqual(unauthorized.allowed, false, 'Unconfirmed domain should be blocked');
  const authorizedByFlag = verifyDomainAuthorization('evil-target.com', { confirmOwnership: true });
  assert.strictEqual(authorizedByFlag.allowed, true, 'Confirmed domain should pass');
  const authorizedByList = verifyDomainAuthorization('example.com', {});
  assert.strictEqual(authorizedByList.allowed, true, 'Allowlist domain should pass');
  console.log('   \x1b[32m✔ Safety gate assertions passed.\x1b[0m');

  // Test 2: Headers Adapter
  console.log('2. Testing Headers Adapter (Strategy.PUBLIC)...');
  const headersRes = await checkHeaders('example.com', { confirmOwnership: true });
  assert.ok(headersRes.domain === 'example.com', 'Headers domain mismatch');
  assert.ok(Array.isArray(headersRes.missing), 'Headers missing list should be array');
  console.log(`   \x1b[32m✔ Headers adapter passed (Missing: ${headersRes.missing.length}).\x1b[0m`);

  // Test 3: CT Logs Subdomains Adapter
  console.log('3. Testing crt.sh Subdomains Adapter...');
  const crtshRes = await fetchCrtShSubdomains('example.com', { confirmOwnership: true });
  assert.ok(Array.isArray(crtshRes.subdomains), 'Subdomains should be array');
  console.log(`   \x1b[32m✔ crt.sh adapter passed (${crtshRes.total_count} subdomains discovered).\x1b[0m`);

  // Test 4: Shodan InternetDB Adapter
  console.log('4. Testing Shodan InternetDB Adapter...');
  const shodanRes = await fetchShodanInternetDB('example.com', { confirmOwnership: true });
  assert.ok(Array.isArray(shodanRes.ports), 'Ports should be array');
  console.log(`   \x1b[32m✔ Shodan adapter passed (${shodanRes.ports.length} ports returned).\x1b[0m`);

  // Test 5: Email Auth Adapter
  console.log('5. Testing Email Auth Adapter...');
  const emailRes = await checkEmailAuth('example.com', { confirmOwnership: true });
  assert.ok(emailRes.spf !== undefined, 'SPF result missing');
  assert.ok(emailRes.dmarc !== undefined, 'DMARC result missing');
  console.log(`   \x1b[32m✔ Email Auth adapter passed (DMARC Present: ${emailRes.dmarc.present}).\x1b[0m`);

  // Test 6: SSL/TLS Scanner Adapter
  console.log('6. Testing SSL/TLS Scanner Adapter...');
  const tlsRes = await probeTls('example.com', { confirmOwnership: true });
  assert.ok(tlsRes.grade !== undefined, 'TLS grade missing');
  console.log(`   \x1b[32m✔ SSL Labs adapter passed (Grade: ${tlsRes.grade}, Protocol: ${tlsRes.protocol}).\x1b[0m`);

  // Test 7: HIBP Breach Adapter
  console.log('7. Testing HIBP Breach Adapter...');
  const hibpRes = await checkBreachExposure('example.com', { confirmOwnership: true });
  assert.ok(typeof hibpRes.found === 'boolean', 'Breach found field missing');
  console.log(`   \x1b[32m✔ HIBP adapter passed (Breach Found: ${hibpRes.found}).\x1b[0m`);

  // Test 8: Local Probe Adapter
  console.log('8. Testing Local Probe Adapter (Strategy.LOCAL)...');
  const localRes = await performLocalProbe('example.com', { confirmOwnership: true });
  assert.ok(localRes.strategy === 'LOCAL', 'Strategy must be LOCAL');
  console.log(`   \x1b[32m✔ Local probe adapter passed (Latency: ${localRes.tcp_latency_ms}ms).\x1b[0m`);

  // Test 9: Master Orchestrated Perimeter Scan
  console.log('9. Testing Master Perimeter Scan Orchestrator...');
  const report = await runPerimeterScan('example.com', { confirmOwnership: true });
  assert.ok(typeof report.risk_score === 'number', 'Risk score must be a number');
  assert.ok(Array.isArray(report.score_breakdown), 'Score breakdown must be array');
  assert.ok(Array.isArray(report.correlated_findings), 'Correlated findings must be array');
  assert.ok(report.telemetry !== undefined, 'Telemetry missing');
  assert.ok(report.telemetry.comparison_to_first_run.reduction_pct > 80, 'Token reduction should be > 80%');
  console.log(`   \x1b[32m✔ Master orchestrator passed! Score: ${report.risk_score}/100, Reduction: ${report.telemetry.comparison_to_first_run.reduction_pct}%\x1b[0m`);

  console.log('\n\x1b[1m\x1b[32m========================================================================\x1b[0m');
  console.log('\x1b[1m\x1b[32m  ALL 9 TEST SUITES COMPLETED AND VERIFIED SUCCESSFULLY! (100% PASS)     \x1b[0m');
  console.log('\x1b[1m\x1b[32m========================================================================\x1b[0m\n');
}

runTests().catch((err) => {
  console.error('\x1b[31mTest Suite Failed:\x1b[0m', err);
  process.exit(1);
});
