/**
 * Regulatory Compliance Auto-Mapper & Threat Intelligence (CISA KEV) Engine
 * Maps security findings to compliance frameworks: SOC 2, PCI-DSS v4.0, ISO 27001, HIPAA, CISA.
 */

// CISA KEV Known Exploited Vulnerabilities Catalog sample signatures
const CISA_KEV_SIGNATURES = {
  'CVE-2021-44228': { name: 'Log4Shell Remote Code Execution', cisa_date: '2021-12-10', ransomware_use: 'Known' },
  'CVE-2017-0144':  { name: 'EternalBlue SMB Remote Code Execution', cisa_date: '2022-02-10', ransomware_use: 'Known' },
  'CVE-2019-11510': { name: 'Pulse Secure VPN Arbitrary File Read', cisa_date: '2022-03-25', ransomware_use: 'Known' },
  'CVE-2023-34362': { name: 'MOVEit Transfer SQL Injection', cisa_date: '2023-06-02', ransomware_use: 'Known' },
  'CVE-2023-2868':  { name: 'Barracuda ESG Command Injection', cisa_date: '2023-05-26', ransomware_use: 'Known' },
  'CVE-2024-3400':  { name: 'Palo Alto PAN-OS Command Injection', cisa_date: '2024-04-12', ransomware_use: 'Known' }
};

// Compliance Framework Mapping Rules
const COMPLIANCE_FRAMEWORKS = {
  'HSTS': {
    frameworks: [
      { id: 'PCI-DSS v4.0', clause: 'Req 4.1', title: 'Strong cryptography in transmission across public networks' },
      { id: 'SOC 2 Type II', clause: 'CC6.6', title: 'Logical boundary protection & encryption in transit' },
      { id: 'HIPAA', clause: '§164.312(e)(1)', title: 'Transmission Security - Encryption specification' },
      { id: 'ISO 27001:2022', clause: 'A.8.24', title: 'Use of Cryptography' }
    ]
  },
  'CSP': {
    frameworks: [
      { id: 'PCI-DSS v4.0', clause: 'Req 6.4.3', title: 'Client-side script authorization & Subresource Integrity' },
      { id: 'SOC 2 Type II', clause: 'CC7.1', title: 'Vulnerability detection and injection defense' },
      { id: 'ISO 27001:2022', clause: 'A.8.28', title: 'Secure Coding & Web Application Protection' }
    ]
  },
  'X-Frame-Options': {
    frameworks: [
      { id: 'SOC 2 Type II', clause: 'CC7.1', title: 'Defense against clickjacking and UI redressing' },
      { id: 'ISO 27001:2022', clause: 'A.8.28', title: 'Application Security Controls' }
    ]
  },
  'DMARC': {
    frameworks: [
      { id: 'CISA BOD 18-01', clause: 'Mandate 1.1', title: 'Enforce DMARC with p=reject or p=quarantine' },
      { id: 'SOC 2 Type II', clause: 'CC6.1', title: 'Protection against organizational domain impersonation' },
      { id: 'ISO 27001:2022', clause: 'A.8.20', title: 'Network & Email Security Controls' }
    ]
  },
  'SPF': {
    frameworks: [
      { id: 'CISA BOD 18-01', clause: 'Mandate 1.2', title: 'Publish valid Sender Policy Framework (SPF)' },
      { id: 'SOC 2 Type II', clause: 'CC6.1', title: 'Email sender verification & spoofing prevention' }
    ]
  },
  'TLS': {
    frameworks: [
      { id: 'PCI-DSS v4.0', clause: 'Req 4.1', title: 'Deprecate TLS 1.0/1.1 and insecure ciphers' },
      { id: 'HIPAA', clause: '§164.312(e)(2)(ii)', title: 'Encryption of Electronic Protected Health Information' },
      { id: 'NIST CSF', clause: 'PR.DS-2', title: 'Data-in-transit is protected' }
    ]
  },
  'Database': {
    frameworks: [
      { id: 'PCI-DSS v4.0', clause: 'Req 1.3', title: 'Direct public access to database ports prohibited' },
      { id: 'SOC 2 Type II', clause: 'CC6.6', title: 'Perimeter firewall controls on data repositories' },
      { id: 'ISO 27001:2022', clause: 'A.8.20', title: 'Network Segmentation & Ingress Filtering' }
    ]
  },
  'ShadowAsset': {
    frameworks: [
      { id: 'SOC 2 Type II', clause: 'CC6.1', title: 'Asset Inventory & Decommissioning Management' },
      { id: 'ISO 27001:2022', clause: 'A.8.1', title: 'User Endpoint and Infrastructure Decommissioning' }
    ]
  }
};

/**
 * Enriches a scan report with Compliance Mappings and CISA KEV tags
 * @param {object} report 
 * @returns {object}
 */
export function enrichWithComplianceAndThreats(report) {
  if (!report) return report;

  // 1. Enrich Deductions with Compliance Tags
  const enrichedBreakdown = (report.score_breakdown || []).map(item => {
    const issueLower = item.issue.toLowerCase();
    let matchedFrameworks = [];

    if (issueLower.includes('strict-transport-security') || issueLower.includes('hsts')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.HSTS.frameworks;
    } else if (issueLower.includes('content-security-policy') || issueLower.includes('csp')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.CSP.frameworks;
    } else if (issueLower.includes('x-frame-options')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS['X-Frame-Options'].frameworks;
    } else if (issueLower.includes('dmarc')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.DMARC.frameworks;
    } else if (issueLower.includes('spf')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.SPF.frameworks;
    } else if (issueLower.includes('tls') || issueLower.includes('cipher') || issueLower.includes('certificate')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.TLS.frameworks;
    } else if (issueLower.includes('database') || issueLower.includes('redis') || issueLower.includes('mysql') || issueLower.includes('mongo')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.Database.frameworks;
    } else if (issueLower.includes('shadow asset')) {
      matchedFrameworks = COMPLIANCE_FRAMEWORKS.ShadowAsset.frameworks;
    }

    return {
      ...item,
      compliance_tags: matchedFrameworks.map(f => `${f.id} (${f.clause})`),
      compliance_details: matchedFrameworks
    };
  });

  // 2. Check for CISA KEV matches on discovered CVEs / ports
  const rawVulns = report.raw?.ports?.vulnerabilities || [];
  const cisaKevMatches = [];

  for (const cve of rawVulns) {
    if (CISA_KEV_SIGNATURES[cve]) {
      cisaKevMatches.push({
        cve,
        name: CISA_KEV_SIGNATURES[cve].name,
        cisa_date: CISA_KEV_SIGNATURES[cve].cisa_date,
        ransomware_use: CISA_KEV_SIGNATURES[cve].ransomware_use,
        action_required: 'Immediate patch required per CISA Emergency Directive'
      });
    }
  }

  // 3. Compute Compliance Readiness Scores
  const totalDeductionsCount = enrichedBreakdown.length;
  const complianceSummary = {
    'SOC 2 Type II': { passed: totalDeductionsCount === 0, status: totalDeductionsCount <= 2 ? 'Compliant' : 'Remediation Required' },
    'PCI-DSS v4.0': { passed: !enrichedBreakdown.some(d => d.issue.toLowerCase().includes('database') || d.issue.toLowerCase().includes('hsts')), status: enrichedBreakdown.some(d => d.issue.toLowerCase().includes('database')) ? 'FAIL (Direct DB Exposed)' : 'PASS' },
    'CISA BOD 18-01': { passed: Boolean(report.raw?.email_auth?.dmarc_present && report.raw?.email_auth?.dmarc_policy !== 'none'), status: (report.raw?.email_auth?.dmarc_present && report.raw?.email_auth?.dmarc_policy !== 'none') ? 'Enforced' : 'Non-Compliant (Missing DMARC Enforcement)' },
    'ISO 27001:2022': { passed: report.risk_score >= 80, status: report.risk_score >= 80 ? 'Aligned' : 'Gaps Identified' }
  };

  report.score_breakdown = enrichedBreakdown;
  report.compliance = {
    summary: complianceSummary,
    cisa_kev_threats: cisaKevMatches
  };

  return report;
}
