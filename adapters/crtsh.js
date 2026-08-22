import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';
import { hasActiveDns, resolveA } from '../utils/dns.js';

export async function fetchCrtShSubdomains(domain, kwargs = {}) {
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
  const queryUrl = `https://crt.sh/?q=%25.${cleanDomain}&output=json`;

  let entries = [];
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    const response = await fetch(queryUrl, {
      headers: {
        'User-Agent': 'Perimeter-CT-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)',
        'Accept': 'application/json'
      },
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (response.ok) {
      const text = await response.text();
      try {
        entries = JSON.parse(text);
      } catch (parseErr) {
        entries = [];
      }
    }
  } catch (err) {
    // If crt.sh is slow/throttling, return graceful fallback
    entries = [];
  }

  // Extract unique subdomains
  const subdomainSet = new Set();
  for (const entry of entries) {
    const names = [entry.common_name, entry.name_value].filter(Boolean);
    for (const name of names) {
      const splitNames = name.split('\n');
      for (const n of splitNames) {
        const cleaned = n.trim().toLowerCase();
        if (cleaned && (cleaned === cleanDomain || cleaned.endsWith('.' + cleanDomain)) && !cleaned.includes('*')) {
          subdomainSet.add(cleaned);
        }
      }
    }
  }

  // Always ensure root domain is included
  subdomainSet.add(cleanDomain);
  const subdomains = Array.from(subdomainSet);

  // Check DNS resolution for discovered subdomains (limit concurrent checks to first 15 for fast performance)
  const dnsChecks = await Promise.all(
    subdomains.slice(0, 15).map(async (sub) => {
      const active = await hasActiveDns(sub, 2500);
      const ips = active ? await resolveA(sub, 1500) : [];
      return {
        subdomain: sub,
        active_dns: active,
        ips
      };
    })
  );

  const activeSubdomains = dnsChecks.filter(d => d.active_dns).map(d => d.subdomain);
  const staleSubdomains = dnsChecks.filter(d => !d.active_dns).map(d => d.subdomain);

  return {
    domain: cleanDomain,
    status: 'success',
    checked_at: timestamp,
    total_count: subdomains.length,
    subdomains: subdomains.sort(),
    verified_records: dnsChecks,
    active_subdomains: activeSubdomains,
    stale_subdomains: staleSubdomains,
    has_shadow_assets: staleSubdomains.length > 0
  };
}

cli({
  site: 'crtsh',
  name: 'subdomains',
  description: 'Enumerate subdomains from Certificate Transparency (CT) logs and verify active DNS resolution',
  access: 'read',
  example: 'webcmd crtsh subdomains example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to query' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'total_count',
    'subdomains',
    'stale_subdomains',
    'has_shadow_assets'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await fetchCrtShSubdomains(domain, kwargs);
  }
});
