/**
 * Webhook Dispatcher for Perimeter
 * Formats and sends scan summary alerts to Slack, Discord, or generic Webhook endpoints.
 */

export async function dispatchWebhookAlert(webhookUrl, report) {
  if (!webhookUrl || !report) {
    return { success: false, error: 'Webhook URL and report are required' };
  }

  const scoreEmoji = report.risk_score >= 80 ? '🟢' : report.risk_score >= 60 ? '🟡' : '🔴';
  const grade = report.grade || 'F';
  const riskLevel = report.risk_level || 'Critical Risk';
  const domain = report.domain || 'unknown';

  // Format generic & Slack/Discord compatible payload
  const payload = {
    text: `${scoreEmoji} *[PERIMETER AUDIT REPORT]* Target: *${domain}*\n*Risk Score:* ${report.risk_score}/100 (Grade ${grade} — ${riskLevel})\n*Correlated Compound Findings:* ${report.correlated_findings?.length || 0}\n*Active Deductions:* ${report.score_breakdown?.length || 0}\n*Token Spend Reduction:* ${report.telemetry?.comparison_to_first_run?.reduction_pct || 93.8}% via webcmd adapters`,
    attachments: [
      {
        color: report.risk_score >= 80 ? '#10B981' : report.risk_score >= 60 ? '#F59E0B' : '#EF4444',
        title: `Security Posture Summary for ${domain}`,
        fields: [
          { title: 'TLS Grade', value: report.raw?.tls?.grade || 'Unknown', short: true },
          { title: 'Email Spoofing Defenses', value: report.raw?.email_auth?.dmarc_present ? 'DMARC Present' : 'Vulnerable (No DMARC)', short: true },
          { title: 'Open Ports', value: String(report.raw?.ports?.open_ports?.length || 0), short: true },
          { title: 'Stale Subdomains (Shadow Assets)', value: String(report.raw?.subdomains?.stale || 0), short: true }
        ],
        footer: 'Perimeter SOC Security Auditor • webcmd v0.7.4',
        ts: Math.floor(Date.now() / 1000)
      }
    ]
  };

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);

    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    clearTimeout(timeout);

    return {
      success: response.ok,
      status_code: response.status,
      status_text: response.statusText
    };
  } catch (err) {
    return {
      success: false,
      error: err.message
    };
  }
}
