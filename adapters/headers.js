import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';

const SECURITY_HEADERS = [
  { name: 'Strict-Transport-Security', key: 'strict-transport-security', weight: 10, desc: 'Enforces HTTPS encrypted connections (HSTS)' },
  { name: 'Content-Security-Policy', key: 'content-security-policy', weight: 8, desc: 'Prevents XSS, data injection, and malicious scripts' },
  { name: 'X-Frame-Options', key: 'x-frame-options', weight: 5, desc: 'Guards against clickjacking attacks' },
  { name: 'X-Content-Type-Options', key: 'x-content-type-options', weight: 4, desc: 'Blocks MIME-type sniffing' },
  { name: 'Referrer-Policy', key: 'referrer-policy', weight: 3, desc: 'Controls referrer information leaks' },
  { name: 'Permissions-Policy', key: 'permissions-policy', weight: 3, desc: 'Restricts browser features like camera, microphone, geolocation' }
];

export async function checkHeaders(domain, kwargs = {}) {
  const auth = verifyDomainAuthorization(domain, kwargs);
  if (!auth.allowed) {
    return {
      error: auth.reason,
      status: 'unauthorized',
      domain
    };
  }

  const cleanDomain = auth.domain;
  const targetUrl = `https://${cleanDomain}`;
  const timestamp = new Date().toISOString();

  let response;
  let html = '';
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);

    response = await fetch(targetUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'Perimeter-Security-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)'
      },
      signal: controller.signal,
      redirect: 'follow'
    });
    clearTimeout(timeout);

    html = await response.text();
  } catch (err) {
    // Try fallback over HTTP if HTTPS initial handshake fails
    try {
      const fallbackUrl = `http://${cleanDomain}`;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);

      response = await fetch(fallbackUrl, {
        headers: {
          'User-Agent': 'Perimeter-Security-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)'
        },
        signal: controller.signal,
        redirect: 'follow'
      });
      clearTimeout(timeout);
      html = await response.text();
    } catch (fallbackErr) {
      return {
        domain: cleanDomain,
        status: 'unreachable',
        error: `Could not connect to ${cleanDomain}: ${err.message}`,
        checked_at: timestamp,
        missing: SECURITY_HEADERS.map(h => h.name),
        present: [],
        external_scripts: [],
        deductions: []
      };
    }
  }

  const responseHeaders = {};
  for (const [key, value] of response.headers.entries()) {
    responseHeaders[key.toLowerCase()] = value;
  }

  const missing = [];
  const present = [];
  const deductions = [];

  for (const secHeader of SECURITY_HEADERS) {
    if (responseHeaders[secHeader.key]) {
      present.push({
        header: secHeader.name,
        value: responseHeaders[secHeader.key]
      });
    } else {
      missing.push(secHeader.name);
      deductions.push({
        issue: `Missing ${secHeader.name} header`,
        deduction: secHeader.weight,
        description: secHeader.desc
      });
    }
  }

  // Extract external third-party script sources to feed supply-chain risk correlation
  const externalScripts = [];
  const scriptRegex = /<script\b[^>]*?\bsrc=["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = scriptRegex.exec(html)) !== null) {
    const src = match[1];
    if (src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//')) {
      try {
        const scriptUrl = src.startsWith('//') ? `https:${src}` : src;
        const scriptHost = new URL(scriptUrl).hostname;
        if (scriptHost && !scriptHost.endsWith(cleanDomain) && !externalScripts.includes(scriptHost)) {
          externalScripts.push(scriptHost);
        }
      } catch (e) {
        // Ignore malformed URL
      }
    }
  }

  return {
    domain: cleanDomain,
    status: 'success',
    checked_at: timestamp,
    status_code: response.status,
    protocol: response.url.startsWith('https') ? 'https' : 'http',
    missing,
    present: present.map(p => p.header),
    headers_detected: present,
    external_scripts: externalScripts,
    deductions
  };
}

cli({
  site: 'headers',
  name: 'check',
  description: 'Audit HTTP security headers and external script dependencies for a domain',
  access: 'read',
  example: 'webcmd headers check example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to inspect' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'status_code',
    'protocol',
    'missing',
    'present',
    'external_scripts'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await checkHeaders(domain, kwargs);
  }
});
