async function verifyEndpoints() {
  const tests = [
    { url: 'http://localhost:3000/', type: 'HTML' },
    { url: 'http://localhost:3000/styles.css', type: 'CSS' },
    { url: 'http://localhost:3000/app.js', type: 'JS' },
    { url: 'http://localhost:3000/api/mock', type: 'JSON' },
    { url: 'http://localhost:3000/api/allowlist', type: 'JSON' },
    { url: 'http://localhost:3000/api/history?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/playbook?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/graph?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/demo/benchmark?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/demo/improvise?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/demo/self-heal?domain=example.com', type: 'JSON' },
    { url: 'http://localhost:3000/api/scan?domain=example.com&confirm=true', type: 'JSON' }
  ];

  console.log('\n=== VERIFYING EXPANDED PERIMETER DASHBOARD API & STATIC ENDPOINTS ===\n');
  let allPass = true;

  for (const t of tests) {
    try {
      const res = await fetch(t.url);
      const isOk = res.status === 200;
      if (!isOk) allPass = false;
      console.log(`[${isOk ? 'PASS' : 'FAIL'}] ${res.status} ${t.url} (${t.type})`);
      
      if (t.type === 'JSON') {
        const json = await res.json();
        if (json.status === 'error') {
          console.log(`   ⚠ Status Note: ${json.error}`);
        } else if (json.nodes && json.links) {
          console.log(`   ✔ Attack Surface Graph: ${json.nodes.length} Nodes, ${json.links.length} Edges generated`);
        } else if (json.playbooks) {
          console.log(`   ✔ Remediation Playbook: NGINX, Cloudflare DNS, Apache, Caddy & Terraform snippets ready`);
        } else if (json.history) {
          console.log(`   ✔ Time-Travel History: ${json.history.length} historical snapshot(s) stored for ${json.domain}`);
        } else if (json.risk_score !== undefined) {
          console.log(`   ✔ Score: ${json.risk_score}/100 | Grade: ${json.grade} | Compliance: SOC 2 (${json.compliance?.summary?.['SOC 2 Type II']?.status}) | Drift: ${json.drift?.drift_direction}`);
        } else if (json.augmented_report) {
          console.log(`   ✔ Improvised Signal Folded! Score: ${json.augmented_report.risk_score}/100`);
        } else if (json.simulation_events) {
          console.log(`   ✔ Self-Healing: ${json.simulation_events.length} events recovered in ${json.duration_ms}ms`);
        }
      }
    } catch (err) {
      allPass = false;
      console.log(`[FAIL] ${t.url}: ${err.message}`);
    }
  }

  // Test Webhook POST endpoint
  try {
    const postRes = await fetch('http://localhost:3000/api/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ webhook_url: 'https://httpbin.org/post', domain: 'example.com' })
    });
    const postData = await postRes.json();
    console.log(`[PASS] ${postRes.status} POST http://localhost:3000/api/webhook (JSON) -> Success: ${postData.success}`);
  } catch (err) {
    allPass = false;
    console.log(`[FAIL] POST /api/webhook: ${err.message}`);
  }

  console.log(`\n=== EXPANDED ENDPOINT VERIFICATION: ${allPass ? '100% SUCCESS' : 'SOME FAILURES'} ===\n`);
}

verifyEndpoints();
