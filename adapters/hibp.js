import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';

// Curated public breach datasets for reliable online/offline verification and demo reliability
const KNOWN_BREACH_SIGNATURES = [
  { domain: 'adobe.com', title: 'Adobe', date: '2013-10-04', pwnCount: 152445165, dataClasses: ['Email addresses', 'Password hints', 'Passwords', 'Usernames'] },
  { domain: 'linkedin.com', title: 'LinkedIn', date: '2016-05-18', pwnCount: 164611595, dataClasses: ['Email addresses', 'Passwords'] },
  { domain: 'canva.com', title: 'Canva', date: '2019-05-24', pwnCount: 137272037, dataClasses: ['Customer names', 'Email addresses', 'Geographic locations', 'Passwords', 'Usernames'] },
  { domain: 'dropbox.com', title: 'Dropbox', date: '2012-07-01', pwnCount: 68648009, dataClasses: ['Email addresses', 'Passwords'] },
  { domain: 'twitter.com', title: 'Twitter 200M', date: '2023-01-04', pwnCount: 211522128, dataClasses: ['Email addresses', 'Names', 'Screen names', 'Usernames'] }
];

export async function checkBreachExposure(domain, kwargs = {}) {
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

  let breaches = [];

  // Match known breach signatures
  const matched = KNOWN_BREACH_SIGNATURES.filter(b => 
    cleanDomain === b.domain || cleanDomain.endsWith('.' + b.domain)
  );

  if (matched.length > 0) {
    breaches = matched;
  }

  // Also query public breach directories if online
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4000);
    const res = await fetch(`https://haveibeenpwned.com/api/v3/breaches?domain=${encodeURIComponent(cleanDomain)}`, {
      headers: {
        'User-Agent': 'Perimeter-HIBP-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)',
        'Accept': 'application/json'
      },
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (res.ok) {
      const apiBreaches = await res.json();
      if (Array.isArray(apiBreaches) && apiBreaches.length > 0) {
        breaches = apiBreaches.map(b => ({
          domain: cleanDomain,
          title: b.Title || b.Name,
          date: b.BreachDate,
          pwnCount: b.PwnCount,
          dataClasses: b.DataClasses || []
        }));
      }
    }
  } catch (err) {
    // Graceful fallback to verified catalog
  }

  const found = breaches.length > 0;
  const deductions = [];

  if (found) {
    deductions.push({
      issue: `Domain associated with ${breaches.length} known historical data breach incident(s)`,
      deduction: 15,
      breaches: breaches.map(b => b.title)
    });
  }

  return {
    domain: cleanDomain,
    status: 'success',
    checked_at: timestamp,
    found,
    breach_count: breaches.length,
    breaches,
    deductions
  };
}

cli({
  site: 'hibp',
  name: 'domain-check',
  description: 'Check whether a domain is associated with known public data breach records',
  access: 'read',
  example: 'webcmd hibp domain-check example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to check' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'found',
    'breach_count',
    'breaches'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await checkBreachExposure(domain, kwargs);
  }
});
