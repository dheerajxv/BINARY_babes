/**
 * Terminal UI and Formatting utilities for Perimeter
 */

export function formatTerminalReport(report) {
  if (report.status === 'error') {
    return `\n\x1b[31m[ERROR]\x1b[0m ${report.error}\n\x1b[33mRemediation:\x1b[0m ${report.remediation}\n`;
  }

  const scoreColor = report.risk_score >= 80 ? '\x1b[32m' : report.risk_score >= 60 ? '\x1b[33m' : '\x1b[31m';
  const reset = '\x1b[0m';
  const bold = '\x1b[1m';
  const cyan = '\x1b[36m';
  const dim = '\x1b[2m';
  const yellow = '\x1b[33m';
  const red = '\x1b[31m';

  let out = '\n';
  out += `${bold}${cyan}========================================================================${reset}\n`;
  out += `${bold}${cyan}  PERIMETER — Attack-Surface & Risk Correlation Report  ${reset}\n`;
  out += `${bold}${cyan}========================================================================${reset}\n\n`;

  out += `  ${bold}Target Domain:${reset}  ${bold}${report.domain}${reset}\n`;
  out += `  ${bold}Risk Score:${reset}     ${scoreColor}${bold}${report.risk_score}/100${reset} (${report.grade} — ${report.risk_level})\n`;
  out += `  ${bold}Scanned At:${reset}     ${report.generated_at}\n\n`;

  out += `  ${bold}${cyan}▶ CORRELATED COMPOUND FINDINGS (${report.correlated_findings.length})${reset}\n`;
  out += `  ${dim}------------------------------------------------------------------------${reset}\n`;

  if (report.correlated_findings.length === 0) {
    out += `  \x1b[32m✔ No compound risks detected across cross-referenced signals.${reset}\n`;
  } else {
    for (const f of report.correlated_findings) {
      const sevColor = f.severity === 'high' || f.severity === 'critical' ? red : yellow;
      out += `  ${sevColor}[${f.severity.toUpperCase()}] ${bold}${f.type}${reset}\n`;
      out += `    ${dim}Detail:${reset}      ${f.detail}\n`;
      out += `    ${dim}Remediation:${reset} ${f.remediation}\n`;
      out += `    ${dim}Sources:${reset}     ${f.sources.map(s => `${s.adapter} (${s.checked_at.split('T')[1].split('.')[0]})`).join(', ')}\n\n`;
    }
  }

  out += `\n  ${bold}${cyan}▶ EXPLAINABLE SCORE BREAKDOWN${reset}\n`;
  out += `  ${dim}------------------------------------------------------------------------${reset}\n`;
  if (report.score_breakdown.length === 0) {
    out += `  \x1b[32m✔ Perfect score! No security deductions applied.${reset}\n`;
  } else {
    for (const d of report.score_breakdown) {
      out += `  • \x1b[31m-${d.deduction} pts\x1b[0m  ${d.issue} ${d.category ? `\x1b[2m[${d.category}]\x1b[0m` : ''}\n`;
    }
  }

  out += `\n  ${bold}${cyan}▶ ADAPTER SIGNAL SUMMARY${reset}\n`;
  out += `  ${dim}------------------------------------------------------------------------${reset}\n`;
  out += `  • TLS Grade:         ${report.raw.tls.grade} (${report.raw.tls.protocol})\n`;
  out += `  • Missing Headers:   ${report.raw.headers.missing.length > 0 ? report.raw.headers.missing.join(', ') : 'None (All present)'}\n`;
  out += `  • CT Subdomains:     ${report.raw.subdomains.count} discovered (${report.raw.subdomains.stale} stale without DNS)\n`;
  out += `  • Open Ports:        ${report.raw.ports.open_ports.length > 0 ? report.raw.ports.open_ports.join(', ') : 'No open sensitive ports'}\n`;
  out += `  • Email Auth (DMARC):${report.raw.email_auth.dmarc_present ? `Present (${report.raw.email_auth.dmarc_policy})` : 'Missing'}\n`;
  out += `  • Breach Exposure:   ${report.raw.breach_exposure.found ? `Found (${report.raw.breach_exposure.count} record[s])` : 'Clean (No matches)'}\n`;

  out += `\n  ${bold}${cyan}▶ WEBCMD EFFICIENCY TELEMETRY${reset}\n`;
  out += `  ${dim}------------------------------------------------------------------------${reset}\n`;
  out += `  • Execution Latency: ${report.telemetry.duration_ms} ms (vs ~${report.telemetry.comparison_to_first_run.duration_ms} ms uncompiled)\n`;
  out += `  • Token Spend:       ${report.telemetry.tokens_used} tokens (vs ~${report.telemetry.comparison_to_first_run.tokens_used} tokens multi-step LLM)\n`;
  out += `  • Token Savings:     \x1b[32m\x1b[1m${report.telemetry.comparison_to_first_run.reduction_pct}% reduction\x1b[0m via compiled webcmd adapters\n`;
  out += `${bold}${cyan}========================================================================${reset}\n\n`;

  return out;
}
