import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const HISTORY_DIR = path.join(__dirname, '..', 'data', 'history');

// Ensure history directory exists
if (!fs.existsSync(HISTORY_DIR)) {
  fs.mkdirSync(HISTORY_DIR, { recursive: true });
}

/**
 * Loads scan history for a specific domain
 * @param {string} domain 
 * @returns {Array<object>}
 */
export function getDomainHistory(domain) {
  if (!domain) return [];
  const cleanDomain = domain.toLowerCase().trim().replace(/[^a-z0-9.-]/g, '_');
  const filePath = path.join(HISTORY_DIR, `${cleanDomain}.json`);

  try {
    if (fs.existsSync(filePath)) {
      const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      return Array.isArray(data) ? data : [];
    }
  } catch (err) {
    // Return empty array on read error
  }
  return [];
}

/**
 * Saves a new scan report snapshot to domain history
 * @param {object} report 
 */
export function saveScanSnapshot(report) {
  if (!report || !report.domain) return;
  const cleanDomain = report.domain.toLowerCase().trim().replace(/[^a-z0-9.-]/g, '_');
  const filePath = path.join(HISTORY_DIR, `${cleanDomain}.json`);

  const history = getDomainHistory(report.domain);

  // Compact snapshot to save space
  const snapshot = {
    domain: report.domain,
    risk_score: report.risk_score,
    grade: report.grade,
    risk_level: report.risk_level,
    deductions_count: report.score_breakdown ? report.score_breakdown.length : 0,
    correlated_count: report.correlated_findings ? report.correlated_findings.length : 0,
    score_breakdown: report.score_breakdown || [],
    correlated_findings: report.correlated_findings || [],
    raw_summary: {
      tls_grade: report.raw?.tls?.grade,
      days_remaining: report.raw?.tls?.days_remaining,
      missing_headers: report.raw?.headers?.missing || [],
      open_ports: report.raw?.ports?.open_ports || [],
      subdomains_count: report.raw?.subdomains?.count || 0,
      stale_subdomains: report.raw?.subdomains?.stale || 0,
      dmarc_policy: report.raw?.email_auth?.dmarc_policy,
      breach_count: report.raw?.breach_exposure?.count || 0
    },
    scanned_at: report.generated_at || new Date().toISOString()
  };

  history.unshift(snapshot);

  // Keep last 15 historical snapshots per domain
  const trimmed = history.slice(0, 15);
  fs.writeFileSync(filePath, JSON.stringify(trimmed, null, 2), 'utf8');
}

/**
 * Computes posture drift between current scan and most recent previous snapshot
 * @param {object} currentReport 
 * @returns {object} Drift comparison details
 */
export function computePostureDrift(currentReport) {
  if (!currentReport || !currentReport.domain) {
    return { has_history: false };
  }

  const history = getDomainHistory(currentReport.domain);
  if (history.length === 0) {
    // Return a simulated baseline drift if first run
    return {
      has_history: false,
      is_baseline: true,
      message: 'Initial baseline scan recorded. Subsequent audits will track posture regression and improvements.'
    };
  }

  const previous = history[0];
  const scoreDelta = currentReport.risk_score - previous.risk_score;

  // Track resolved vs newly emerged deductions
  const currentIssues = (currentReport.score_breakdown || []).map(d => d.issue);
  const prevIssues = (previous.score_breakdown || []).map(d => d.issue);

  const resolvedIssues = prevIssues.filter(i => !currentIssues.includes(i));
  const newlyIntroducedIssues = currentIssues.filter(i => !prevIssues.includes(i));

  // Cert days change
  const currentDays = currentReport.raw?.tls?.days_remaining;
  const prevDays = previous.raw_summary?.days_remaining;
  const daysElapsed = (currentDays !== null && prevDays !== null && currentDays !== undefined && prevDays !== undefined)
    ? prevDays - currentDays
    : null;

  return {
    has_history: true,
    previous_scan_at: previous.scanned_at,
    previous_score: previous.risk_score,
    current_score: currentReport.risk_score,
    score_delta: scoreDelta,
    drift_direction: scoreDelta > 0 ? 'improved' : scoreDelta < 0 ? 'degraded' : 'unchanged',
    resolved_issues: resolvedIssues,
    new_issues: newlyIntroducedIssues,
    days_elapsed: daysElapsed,
    history_count: history.length,
    timeline: history.slice(0, 5).map(h => ({
      score: h.risk_score,
      grade: h.grade,
      scanned_at: h.scanned_at
    }))
  };
}
