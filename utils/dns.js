import dns from 'dns/promises';

/**
 * Resolves IPv4 (A) records for a domain with timeout.
 */
export async function resolveA(domain, timeoutMs = 3000) {
  try {
    const promise = dns.resolve4(domain);
    const timeout = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('DNS A query timed out')), timeoutMs)
    );
    return await Promise.race([promise, timeout]);
  } catch (err) {
    return [];
  }
}

/**
 * Resolves IPv6 (AAAA) records for a domain with timeout.
 */
export async function resolveAAAA(domain, timeoutMs = 3000) {
  try {
    const promise = dns.resolve6(domain);
    const timeout = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('DNS AAAA query timed out')), timeoutMs)
    );
    return await Promise.race([promise, timeout]);
  } catch (err) {
    return [];
  }
}

/**
 * Checks if a domain has any active A or AAAA records.
 */
export async function hasActiveDns(domain, timeoutMs = 3000) {
  const [aRecords, aaaaRecords] = await Promise.all([
    resolveA(domain, timeoutMs),
    resolveAAAA(domain, timeoutMs)
  ]);
  return aRecords.length > 0 || aaaaRecords.length > 0;
}

/**
 * Resolves TXT records for a domain (useful for SPF, DMARC, DKIM).
 */
export async function resolveTXT(domain, timeoutMs = 3000) {
  try {
    const promise = dns.resolveTxt(domain);
    const timeout = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('DNS TXT query timed out')), timeoutMs)
    );
    const records = await Promise.race([promise, timeout]);
    return records.map(entry => entry.join(''));
  } catch (err) {
    return [];
  }
}

/**
 * Resolves MX records for a domain.
 */
export async function resolveMX(domain, timeoutMs = 3000) {
  try {
    const promise = dns.resolveMx(domain);
    const timeout = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('DNS MX query timed out')), timeoutMs)
    );
    return await Promise.race([promise, timeout]);
  } catch (err) {
    return [];
  }
}
