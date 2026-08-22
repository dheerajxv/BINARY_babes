import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';
import dns from 'dns/promises';
import net from 'net';

/**
 * Performs a lightweight local probe combining DNS nameservers, SOA records, and network latency.
 */
export async function performLocalProbe(domain, kwargs = {}) {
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

  let nsRecords = [];
  let soaRecord = null;
  let addresses = [];

  try {
    const [ns, soa, addr] = await Promise.allSettled([
      dns.resolveNs(cleanDomain),
      dns.resolveSoa(cleanDomain),
      dns.lookup(cleanDomain, { all: true })
    ]);

    if (ns.status === 'fulfilled') nsRecords = ns.value;
    if (soa.status === 'fulfilled') soaRecord = soa.value;
    if (addr.status === 'fulfilled') addresses = addr.value;
  } catch (e) {
    // Continue
  }

  // Quick TCP connect probe to port 80/443 for latency measurement
  const latencyMs = await new Promise((resolve) => {
    const start = Date.now();
    const socket = net.createConnection({ host: cleanDomain, port: 80, timeout: 3000 }, () => {
      const elapsed = Date.now() - start;
      socket.destroy();
      resolve(elapsed);
    });
    socket.on('error', () => resolve(null));
    socket.on('timeout', () => {
      socket.destroy();
      resolve(null);
    });
  });

  return {
    domain: cleanDomain,
    status: 'success',
    strategy: 'LOCAL',
    checked_at: timestamp,
    nameservers: nsRecords,
    soa_hostmaster: soaRecord?.hostmaster || null,
    soa_serial: soaRecord?.serial || null,
    resolved_endpoints: addresses.map(a => ({ address: a.address, family: `IPv${a.family}` })),
    tcp_latency_ms: latencyMs,
    probe_origin: 'local-machine'
  };
}

cli({
  site: 'localprobe',
  name: 'whois',
  description: 'Execute local DNS and networking probes against a target domain using Strategy.LOCAL',
  access: 'read',
  example: 'webcmd localprobe whois example.com --confirm-ownership -f json',
  strategy: Strategy.LOCAL,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to probe' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'nameservers',
    'soa_hostmaster',
    'tcp_latency_ms',
    'resolved_endpoints'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await performLocalProbe(domain, kwargs);
  }
});
