import tls from 'tls';
import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';

export async function probeTls(domain, kwargs = {}) {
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

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: cleanDomain,
        port: 443,
        servername: cleanDomain,
        rejectUnauthorized: false,
        timeout: 5000
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;

          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            resolve({
              domain: cleanDomain,
              status: 'no_certificate',
              grade: 'F',
              checked_at: timestamp,
              issues: ['No SSL/TLS certificate returned on port 443']
            });
            return;
          }

          const validFrom = new Date(cert.valid_from);
          const validTo = new Date(cert.valid_to);
          const now = new Date();
          const daysRemaining = Math.round((validTo - now) / (1000 * 60 * 60 * 24));

          const issues = [];
          const deductions = [];

          // Protocol check
          if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3') {
            issues.push(`Deprecated TLS protocol (${protocol})`);
            deductions.push({ issue: `Deprecated ${protocol} in use`, deduction: 20 });
          }

          // Expiration check
          if (daysRemaining < 0) {
            issues.push('Certificate is EXPIRED');
            deductions.push({ issue: 'Expired SSL/TLS certificate', deduction: 30 });
          } else if (daysRemaining <= 14) {
            issues.push(`Certificate expiring soon (${daysRemaining} days remaining)`);
            deductions.push({ issue: `Certificate expiring in ${daysRemaining} days`, deduction: 8 });
          }

          // Cipher check
          if (cipher && (cipher.name.includes('RC4') || cipher.name.includes('DES') || cipher.name.includes('NULL'))) {
            issues.push(`Weak cipher suite in use: ${cipher.name}`);
            deductions.push({ issue: `Weak cipher suite (${cipher.name})`, deduction: 15 });
          }

          // Certificate validity
          if (!authorized && authError) {
            issues.push(`Untrusted certificate chain: ${authError}`);
            deductions.push({ issue: `Untrusted cert chain (${authError})`, deduction: 15 });
          }

          // Determine TLS grade
          let grade = 'A';
          if (deductions.some(d => d.deduction >= 25)) grade = 'F';
          else if (deductions.some(d => d.deduction >= 15)) grade = 'C';
          else if (deductions.some(d => d.deduction >= 10)) grade = 'B';
          else if (protocol === 'TLSv1.3' && deductions.length === 0) grade = 'A+';

          // Extract Subject Alternative Names
          const sans = cert.subjectaltname 
            ? cert.subjectaltname.split(', ').map(s => s.replace('DNS:', '')) 
            : [];

          resolve({
            domain: cleanDomain,
            status: 'success',
            checked_at: timestamp,
            grade,
            protocol,
            cipher: cipher ? `${cipher.name} (${cipher.version})` : 'Unknown',
            authorized,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
            subject: cert.subject?.CN || cleanDomain,
            valid_from: cert.valid_from,
            valid_to: cert.valid_to,
            days_remaining: daysRemaining,
            sans: sans.slice(0, 10),
            issues,
            deductions
          });
        } catch (e) {
          resolve({
            domain: cleanDomain,
            status: 'tls_inspection_error',
            grade: 'F',
            checked_at: timestamp,
            error: e.message,
            issues: ['Failed to parse TLS handshake details']
          });
        }
      }
    );

    socket.on('error', (err) => {
      resolve({
        domain: cleanDomain,
        status: 'tls_connection_failed',
        grade: 'F',
        checked_at: timestamp,
        error: err.message,
        issues: [`TLS handshake failed: ${err.message}`],
        deductions: [{ issue: 'TLS handshake failed or port 443 closed', deduction: 25 }]
      });
    });

    socket.setTimeout(5000, () => {
      socket.destroy();
      resolve({
        domain: cleanDomain,
        status: 'tls_timeout',
        grade: 'F',
        checked_at: timestamp,
        error: 'TLS handshake timed out',
        issues: ['TLS handshake timed out after 5000ms'],
        deductions: [{ issue: 'TLS handshake timeout', deduction: 20 }]
      });
    });
  });
}

cli({
  site: 'sslabs',
  name: 'scan',
  description: 'Evaluate TLS certificate validity, protocol strength, cipher suites, and assign TLS grade',
  access: 'read',
  example: 'webcmd sslabs scan example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to inspect' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'grade',
    'protocol',
    'cipher',
    'days_remaining',
    'issues'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await probeTls(domain, kwargs);
  }
});
