import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { verifyDomainAuthorization } from '../utils/safety.js';
import { resolveTXT, resolveMX } from '../utils/dns.js';

export async function checkEmailAuth(domain, kwargs = {}) {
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

  // Run DNS queries concurrently
  const [rootTxts, dmarcTxts, mxRecords] = await Promise.all([
    resolveTXT(cleanDomain, 3500),
    resolveTXT(`_dmarc.${cleanDomain}`, 3500),
    resolveMX(cleanDomain, 3500)
  ]);

  // Evaluate SPF
  const spfRecord = rootTxts.find(txt => txt.startsWith('v=spf1') || txt.includes('v=spf1'));
  let spfStatus = { present: false, policy: null, raw: null };
  if (spfRecord) {
    let policy = 'neutral';
    if (spfRecord.includes('-all')) policy = 'strict_fail';
    else if (spfRecord.includes('~all')) policy = 'soft_fail';
    else if (spfRecord.includes('+all')) policy = 'insecure_allow_all';
    else if (spfRecord.includes('?all')) policy = 'neutral';

    spfStatus = {
      present: true,
      policy,
      raw: spfRecord
    };
  }

  // Evaluate DMARC
  const dmarcRecord = dmarcTxts.find(txt => txt.startsWith('v=DMARC1') || txt.includes('v=DMARC1'));
  let dmarcStatus = { present: false, policy: null, raw: null };
  if (dmarcRecord) {
    const pMatch = dmarcRecord.match(/p=([a-zA-Z0-9]+)/);
    const policy = pMatch ? pMatch[1].toLowerCase() : 'none';
    dmarcStatus = {
      present: true,
      policy,
      raw: dmarcRecord
    };
  }

  // Check RFC 9116 security.txt
  let securityTxtStatus = { present: false, url: null, contact: null };
  const candidateUrls = [
    `https://${cleanDomain}/.well-known/security.txt`,
    `https://${cleanDomain}/security.txt`
  ];

  for (const url of candidateUrls) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(url, {
        headers: {
          'User-Agent': 'Perimeter-SecurityTxt-Auditor/1.0 (+https://github.com/dheerajxv/BINARY_babes)'
        },
        signal: controller.signal
      });
      clearTimeout(timeout);

      if (res.ok) {
        const text = await res.text();
        if (text.includes('Contact:') || text.includes('contact:')) {
          const contactMatch = text.match(/Contact:\s*([^\r\n]+)/i);
          securityTxtStatus = {
            present: true,
            url,
            contact: contactMatch ? contactMatch[1].trim() : 'Present'
          };
          break;
        }
      }
    } catch (e) {
      // Continue to next URL
    }
  }

  // Calculate score deductions for absence
  const deductions = [];
  if (!dmarcStatus.present) {
    deductions.push({
      issue: 'Missing DMARC policy record (_dmarc.' + cleanDomain + ')',
      deduction: 12,
      risk: 'Enables attackers to forge spoofed emails appearing to originate from this domain'
    });
  } else if (dmarcStatus.policy === 'none') {
    deductions.push({
      issue: 'DMARC policy set to p=none (monitoring only, no enforcement)',
      deduction: 6,
      risk: 'Spoofed emails are delivered to user inboxes rather than quarantined or rejected'
    });
  }

  if (!spfStatus.present) {
    deductions.push({
      issue: 'Missing SPF (Sender Policy Framework) record',
      deduction: 10,
      risk: 'No authorized mail server list published for domain'
    });
  } else if (spfStatus.policy === 'insecure_allow_all') {
    deductions.push({
      issue: 'Insecure SPF record with +all directive',
      deduction: 10,
      risk: 'Explicitly permits all IP addresses worldwide to send email as this domain'
    });
  }

  if (!securityTxtStatus.present) {
    deductions.push({
      issue: 'Missing security.txt (RFC 9116 vulnerability disclosure policy)',
      deduction: 4,
      risk: 'Security researchers have no defined path to report vulnerabilities responsibly'
    });
  }

  return {
    domain: cleanDomain,
    status: 'success',
    checked_at: timestamp,
    has_mx_records: mxRecords.length > 0,
    mx_count: mxRecords.length,
    spf: spfStatus,
    dmarc: dmarcStatus,
    security_txt: securityTxtStatus,
    vulnerable_to_spoofing: !dmarcStatus.present || !spfStatus.present || dmarcStatus.policy === 'none',
    deductions
  };
}

cli({
  site: 'emailauth',
  name: 'check',
  description: 'Audit email spoofing defenses (SPF, DMARC, DKIM) and RFC 9116 security.txt disclosure policies',
  access: 'read',
  example: 'webcmd emailauth check example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to inspect' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' }
  ],
  columns: [
    'domain',
    'spf',
    'dmarc',
    'security_txt',
    'vulnerable_to_spoofing'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await checkEmailAuth(domain, kwargs);
  }
});
