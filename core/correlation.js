/**
 * Correlation Engine for Perimeter
 * Cross-references findings across independent adapters to detect compound risks
 * with full provenance tracking.
 */

export function runCorrelationEngine(domain, rawResults) {
  const correlatedFindings = [];
  const nowIso = new Date().toISOString();

  const {
    headers = {},
    crtsh = {},
    shodan = {},
    emailauth = {},
    sslabs = {},
    hibp = {}
  } = rawResults;

  // --- Rule 1: Shadow Assets (crt.sh + DNS resolution) ---
  if (crtsh.stale_subdomains && crtsh.stale_subdomains.length > 0) {
    const staleList = crtsh.stale_subdomains.slice(0, 3).join(', ');
    const moreCount = crtsh.stale_subdomains.length > 3 ? ` (+${crtsh.stale_subdomains.length - 3} more)` : '';
    correlatedFindings.push({
      type: 'shadow_asset',
      severity: 'medium',
      detail: `${staleList}${moreCount} has a valid certificate in Certificate Transparency logs but no active A/AAAA DNS records — likely forgotten or decommissioned infrastructure vulnerable to takeover`,
      remediation: 'Revoke the certificate or restore/decommission the subdomain DNS and certificates formally',
      sources: [
        { adapter: 'crtsh.subdomains', checked_at: crtsh.checked_at || nowIso }
      ]
    });
  }

  // --- Rule 2: Compound Exposure (Shodan open ports + HIBP breach records) ---
  const hasOpenPorts = shodan.ports && shodan.ports.length > 0;
  const hasBreaches = hibp.found && hibp.breach_count > 0;

  if (hasOpenPorts && hasBreaches) {
    const sensitiveServices = shodan.sensitive_exposures?.map(s => s.service).join(', ') || `ports ${shodan.ports.slice(0, 4).join(', ')}`;
    correlatedFindings.push({
      type: 'compound_exposure',
      severity: 'high',
      detail: `${domain} has exposed services (${sensitiveServices}) on Shodan and the domain is associated with known public data breach records (${hibp.breaches?.map(b => b.title).join(', ') || 'historical leaks'})`,
      remediation: 'Rotate credentials tied to exposed services, enforce multi-factor authentication, and restrict port access using firewall allowlists',
      sources: [
        { adapter: 'shodan.ports', checked_at: shodan.checked_at || nowIso },
        { adapter: 'hibp.domain-check', checked_at: hibp.checked_at || nowIso }
      ]
    });
  }

  // --- Rule 3: Supply-Chain Risk (External script origins + Breach exposure / Missing CSP) ---
  const externalScripts = headers.external_scripts || [];
  const missingCsp = headers.missing && headers.missing.includes('Content-Security-Policy');

  if (externalScripts.length > 0 && (missingCsp || hasBreaches)) {
    const scriptSamples = externalScripts.slice(0, 3).join(', ');
    correlatedFindings.push({
      type: 'supply_chain_risk',
      severity: 'high',
      detail: `Domain loads external scripts from third-party origins (${scriptSamples}) without strict Content-Security-Policy (CSP) enforcement`,
      remediation: 'Audit third-party script providers, enforce Subresource Integrity (SRI) hashes, and restrict script execution via Content-Security-Policy',
      sources: [
        { adapter: 'headers.check', checked_at: headers.checked_at || nowIso },
        ...(hasBreaches ? [{ adapter: 'hibp.domain-check', checked_at: hibp.checked_at || nowIso }] : [])
      ]
    });
  }

  // --- Rule 4: Email Impersonation & Phishing Exposure ---
  if (emailauth.vulnerable_to_spoofing && headers.status === 'success') {
    const missingItems = [];
    if (!emailauth.spf?.present) missingItems.push('SPF');
    if (!emailauth.dmarc?.present) missingItems.push('DMARC');
    else if (emailauth.dmarc?.policy === 'none') missingItems.push('DMARC (enforcement disabled: p=none)');

    correlatedFindings.push({
      type: 'email_spoofing_exposure',
      severity: 'high',
      detail: `Domain hosts an active web presence but lacks email authentication protection (${missingItems.join(', ')}), enabling malicious actors to forge spoofed emails`,
      remediation: 'Publish strict SPF records and deploy a DMARC policy with p=quarantine or p=reject enforcement',
      sources: [
        { adapter: 'emailauth.check', checked_at: emailauth.checked_at || nowIso }
      ]
    });
  }

  // --- Rule 5: Deprecated Cryptography / Expiring TLS ---
  if (sslabs.issues && sslabs.issues.length > 0 && sslabs.grade && ['B', 'C', 'F'].includes(sslabs.grade)) {
    correlatedFindings.push({
      type: 'weak_cryptographic_perimeter',
      severity: sslabs.grade === 'F' ? 'high' : 'medium',
      detail: `TLS configuration evaluated at Grade ${sslabs.grade}: ${sslabs.issues.join('; ')}`,
      remediation: 'Upgrade to TLSv1.3, disable deprecated ciphers, and ensure certificates are renewed prior to expiration',
      sources: [
        { adapter: 'sslabs.scan', checked_at: sslabs.checked_at || nowIso }
      ]
    });
  }

  return correlatedFindings;
}
