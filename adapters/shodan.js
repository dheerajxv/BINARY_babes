import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';
import { resolveA } from '../utils/dns.js';

const SENSITIVE_PORTS = {
  21: { service: 'FTP', severity: 'medium', risk: 'Unencrypted file transfer' },
  22: { service: 'SSH', severity: 'low', risk: 'Remote shell access' },
  23: { service: 'Telnet', severity: 'high', risk: 'Insecure plaintext terminal' },
  3306: { service: 'MySQL', severity: 'high', risk: 'Direct database exposure' },
  5432: { service: 'PostgreSQL', severity: 'high', risk: 'Direct database exposure' },
  6379: { service: 'Redis', severity: 'critical', risk: 'In-memory database without auth default' },
  9200: { service: 'Elasticsearch', severity: 'high', risk: 'Search cluster exposure' },
  27017: { service: 'MongoDB', severity: 'critical', risk: 'NoSQL database exposure' },
  3389: { service: 'RDP', severity: 'high', risk: 'Remote desktop protocol' },
  8080: { service: 'HTTP-Alt/Proxy', severity: 'low', risk: 'Alternative web service' },
  8443: { service: 'HTTPS-Alt/Admin', severity: 'low', risk: 'Management interface' }
};

export async function fetchShodanInternetDB(domain, kwargs = {}) {
  const auth = verifyDomainAuthorization(domain, kwargs);
  if (!auth.allowed) {
    return {
      error: auth.reason,
      status: 'unauthorized',
      domain
    };
  }

  const cleanDomain = auth.domain;
  const timestamp = new Date().toISOString();

  const ips = await resolveA(cleanDomain, 3000);
  if (!ips || ips.length === 0) {
    return {
      domain: cleanDomain,
      status: 'dns_failed',
      error: `Could not resolve A record for ${cleanDomain}`,
      checked_at: timestamp,
      ip: null,
      ports: [],
      vulns: [],
      tags: [],
      cpes: [],
      hostnames: []
    };
  }

  const targetIp = ips[0];
  let shodanData = {
    ip: targetIp,
    ports: [],
    vulns: [],
    tags: [],
    cpes: [],
    hostnames: []
  };

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);

    const response = await fetch(`https://internetdb.shodan.io/${targetIp}`, {
      headers: {
        'User-Agent': 'Perimeter-Shodan-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)',
        'Accept': 'application/json'
      },
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (response.ok) {
      shodanData = await response.json();
    }
  } catch (err) {
    // If not in InternetDB or network timeout, shodanData remains default
  }

  const ports = shodanData.ports || [];
  const sensitiveExposures = [];

  for (const port of ports) {
    if (SENSITIVE_PORTS[port]) {
      sensitiveExposures.push({
        port,
        service: SENSITIVE_PORTS[port].service,
        severity: SENSITIVE_PORTS[port].severity,
        risk: SENSITIVE_PORTS[port].risk
      });
    }
  }

  return {
    domain: cleanDomain,
    status: 'success',
    checked_at: timestamp,
    target_ip: targetIp,
    all_resolved_ips: ips,
    ports: ports,
    port_count: ports.length,
    vulnerabilities: shodanData.vulns || [],
    tags: shodanData.tags || [],
    cpes: shodanData.cpes || [],
    hostnames: shodanData.hostnames || [],
    sensitive_exposures: sensitiveExposures,
    has_database_exposure: sensitiveExposures.some(s => s.severity === 'critical' || s.severity === 'high')
  };
}

cli({
  site: 'shodan',
  name: 'ports',
  description: 'Lookup exposed ports, services, and CVEs for a domain host via Shodan InternetDB',
  access: 'read',
  example: 'webcmd shodan ports example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to check' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'target_ip',
    'ports',
    'vulnerabilities',
    'sensitive_exposures'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await fetchShodanInternetDB(domain, kwargs);
  }
});
