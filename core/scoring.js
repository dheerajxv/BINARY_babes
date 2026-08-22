/**
 * Explainable Scoring Engine for Perimeter
 * Computes an auditable 0-100 risk posture score with an explicit breakdown
 * of each point deducted and why.
 */

export function calculateRiskScore(rawResults, correlatedFindings) {
  const deductions = [];
  let score = 100;

  const {
    headers = {},
    emailauth = {},
    sslabs = {},
    shodan = {},
    hibp = {}
  } = rawResults;

  // 1. Headers deductions
  if (headers.deductions && Array.isArray(headers.deductions)) {
    for (const d of headers.deductions) {
      deductions.push({
        issue: d.issue,
        deduction: d.deduction,
        category: 'HTTP Headers'
      });
    }
  }

  // 2. Email Auth deductions
  if (emailauth.deductions && Array.isArray(emailauth.deductions)) {
    for (const d of emailauth.deductions) {
      deductions.push({
        issue: d.issue,
        deduction: d.deduction,
        category: 'Email Authentication'
      });
    }
  }

  // 3. SSL/TLS deductions
  if (sslabs.deductions && Array.isArray(sslabs.deductions)) {
    for (const d of sslabs.deductions) {
      deductions.push({
        issue: d.issue,
        deduction: d.deduction,
        category: 'TLS Configuration'
      });
    }
  }

  // 4. Shodan sensitive port deductions
  if (shodan.sensitive_exposures && Array.isArray(shodan.sensitive_exposures)) {
    for (const s of shodan.sensitive_exposures) {
      const penalty = s.severity === 'critical' ? 20 : s.severity === 'high' ? 12 : 5;
      deductions.push({
        issue: `Exposed ${s.service} service on port ${s.port} (${s.risk})`,
        deduction: penalty,
        category: 'Attack Surface'
      });
    }
  }

  // 5. HIBP breach deductions
  if (hibp.deductions && Array.isArray(hibp.deductions)) {
    for (const d of hibp.deductions) {
      deductions.push({
        issue: d.issue,
        deduction: d.deduction,
        category: 'Threat Intelligence'
      });
    }
  }

  // 6. Correlated compound risk deductions
  for (const finding of correlatedFindings) {
    let compoundPenalty = 0;
    if (finding.type === 'shadow_asset') compoundPenalty = 8;
    else if (finding.type === 'compound_exposure') compoundPenalty = 15;
    else if (finding.type === 'supply_chain_risk') compoundPenalty = 10;
    else if (finding.type === 'email_spoofing_exposure') compoundPenalty = 8;
    else if (finding.type === 'weak_cryptographic_perimeter') compoundPenalty = 8;

    if (compoundPenalty > 0) {
      deductions.push({
        issue: `Compound: ${finding.type.replace(/_/g, ' ')} (${finding.severity})`,
        deduction: compoundPenalty,
        category: 'Correlated Risks'
      });
    }
  }

  // Compute final score
  const totalDeductions = deductions.reduce((acc, d) => acc + d.deduction, 0);
  score = Math.max(0, Math.min(100, 100 - totalDeductions));

  // Determine overall letter grade & risk level
  let riskLevel = 'Low Risk';
  let grade = 'A';
  if (score < 40) {
    riskLevel = 'Critical Risk';
    grade = 'F';
  } else if (score < 60) {
    riskLevel = 'High Risk';
    grade = 'D';
  } else if (score < 75) {
    riskLevel = 'Moderate Risk';
    grade = 'C';
  } else if (score < 90) {
    riskLevel = 'Elevated Risk';
    grade = 'B';
  }

  return {
    score,
    grade,
    risk_level: riskLevel,
    total_deductions: totalDeductions,
    score_breakdown: deductions
  };
}
