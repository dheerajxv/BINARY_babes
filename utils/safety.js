import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ALLOWLIST_FILE = path.join(__dirname, '..', 'allowed-domains.json');

/**
 * Loads the local allowed domains list.
 * @returns {string[]}
 */
export function getAllowlist() {
  try {
    if (fs.existsSync(ALLOWLIST_FILE)) {
      const data = JSON.parse(fs.readFileSync(ALLOWLIST_FILE, 'utf8'));
      return Array.isArray(data) ? data : [];
    }
  } catch (err) {
    // If parse error, fallback to empty list
  }
  return [
    'example.com',
    'scanme.nmap.org',
    'localhost',
    '127.0.0.1'
  ];
}

/**
 * Verifies that scanning the target domain is authorized.
 * Either explicitly confirmed via --confirm-ownership flag
 * or present in the local allowlist.
 * 
 * @param {string} domain 
 * @param {object} options 
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function verifyDomainAuthorization(domain, options = {}) {
  if (!domain || typeof domain !== 'string') {
    return {
      allowed: false,
      reason: 'No target domain provided.'
    };
  }

  const cleanDomain = domain.toLowerCase().trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  const confirmOwnership = Boolean(
    options.confirmOwnership ||
    options['confirm-ownership'] ||
    options.confirm_ownership ||
    options.confirm ||
    options.c
  );

  if (confirmOwnership) {
    return { allowed: true, domain: cleanDomain };
  }

  const allowlist = getAllowlist().map(d => d.toLowerCase().trim());
  const isAllowed = allowlist.some(allowedDomain => 
    cleanDomain === allowedDomain || cleanDomain.endsWith('.' + allowedDomain)
  );

  if (isAllowed) {
    return { allowed: true, domain: cleanDomain };
  }

  return {
    allowed: false,
    domain: cleanDomain,
    reason: `Safety Check Failed: '${cleanDomain}' is not in allowed-domains.json and --confirm-ownership flag was not provided. Perimeter enforces authorized-only scanning.`
  };
}
