import { verifyDomainAuthorization } from '../utils/safety.js';
import { checkHeaders } from '../adapters/headers.js';
import { fetchCrtShSubdomains } from '../adapters/crtsh.js';
import { fetchShodanInternetDB } from '../adapters/shodan.js';
import { checkEmailAuth } from '../adapters/emailauth.js';
import { probeTls } from '../adapters/sslabs.js';
import { checkBreachExposure } from '../adapters/hibp.js';
import { performLocalProbe } from '../adapters/localprobe.js';
import { runCorrelationEngine } from './correlation.js';
import { calculateRiskScore } from './scoring.js';
import { TelemetryTracker } from './telemetry.js';
import { computePostureDrift, saveScanSnapshot } from './history.js';
import { enrichWithComplianceAndThreats } from './compliance.js';
import { generateRemediationPlaybook } from './playbook.js';
import { generateAttackSurfaceGraph } from './graph.js';

/**
 * Runs the full orchestrated Perimeter audit against a target domain.
 */
export async function runPerimeterScan(domain, kwargs = {}) {
  const auth = verifyDomainAuthorization(domain, kwargs);
  if (!auth.allowed) {
    return {
      status: 'error',
      error: auth.reason,
      domain: domain || 'unknown',
      remediation: 'Pass the --confirm-ownership flag or add the domain to allowed-domains.json'
    };
  }

  const cleanDomain = auth.domain;
  const telemetry = new TelemetryTracker(cleanDomain);
  const startTime = new Date().toISOString();

  // Execute all leaf adapters concurrently with resilient error-isolation
  const [
    headersRes,
    crtshRes,
    shodanRes,
    emailauthRes,
    sslabsRes,
    hibpRes,
    localprobeRes
  ] = await Promise.allSettled([
    checkHeaders(cleanDomain, kwargs),
    fetchCrtShSubdomains(cleanDomain, kwargs),
    fetchShodanInternetDB(cleanDomain, kwargs),
    checkEmailAuth(cleanDomain, kwargs),
    probeTls(cleanDomain, kwargs),
    checkBreachExposure(cleanDomain, kwargs),
    performLocalProbe(cleanDomain, kwargs)
  ]);

  const rawResults = {
    headers: headersRes.status === 'fulfilled' ? headersRes.value : { status: 'error', error: headersRes.reason?.message },
    crtsh: crtshRes.status === 'fulfilled' ? crtshRes.value : { status: 'error', error: crtshRes.reason?.message },
    shodan: shodanRes.status === 'fulfilled' ? shodanRes.value : { status: 'error', error: shodanRes.reason?.message },
    emailauth: emailauthRes.status === 'fulfilled' ? emailauthRes.value : { status: 'error', error: emailauthRes.reason?.message },
    sslabs: sslabsRes.status === 'fulfilled' ? sslabsRes.value : { status: 'error', error: sslabsRes.reason?.message },
    hibp: hibpRes.status === 'fulfilled' ? hibpRes.value : { status: 'error', error: hibpRes.reason?.message },
    localprobe: localprobeRes.status === 'fulfilled' ? localprobeRes.value : { status: 'error', error: localprobeRes.reason?.message }
  };

  // Run multi-signal correlation engine
  const correlatedFindings = runCorrelationEngine(cleanDomain, rawResults);

  // Compute explainable risk scoring
  const scoring = calculateRiskScore(rawResults, correlatedFindings);

  // Finalize token & latency benchmarking
  const performanceMetrics = telemetry.finish();

  const report = {
    domain: cleanDomain,
    risk_score: scoring.score,
    grade: scoring.grade,
    risk_level: scoring.risk_level,
    score_breakdown: scoring.score_breakdown,
    correlated_findings: correlatedFindings,
    raw: {
      tls: {
        grade: rawResults.sslabs.grade || 'Unknown',
        protocol: rawResults.sslabs.protocol || 'Unknown',
        days_remaining: rawResults.sslabs.days_remaining ?? null,
        issues: rawResults.sslabs.issues || []
      },
      headers: {
        missing: rawResults.headers.missing || [],
        present: rawResults.headers.present || [],
        external_scripts: rawResults.headers.external_scripts || []
      },
      subdomains: {
        count: rawResults.crtsh.total_count || 0,
        active: rawResults.crtsh.active_subdomains?.length || 0,
        stale: rawResults.crtsh.stale_subdomains?.length || 0,
        subdomains: rawResults.crtsh.subdomains || [],
        stale_subdomains: rawResults.crtsh.stale_subdomains || []
      },
      ports: {
        open_ports: rawResults.shodan.ports || [],
        target_ip: rawResults.shodan.target_ip || null,
        sensitive: rawResults.shodan.sensitive_exposures || [],
        vulnerabilities: rawResults.shodan.vulnerabilities || []
      },
      email_auth: {
        spf_present: Boolean(rawResults.emailauth.spf?.present),
        dmarc_present: Boolean(rawResults.emailauth.dmarc?.present),
        dmarc_policy: rawResults.emailauth.dmarc?.policy || 'none',
        security_txt: Boolean(rawResults.emailauth.security_txt?.present)
      },
      breach_exposure: {
        found: Boolean(rawResults.hibp.found),
        count: rawResults.hibp.breach_count || 0,
        breaches: rawResults.hibp.breaches || []
      },
      local_probe: {
        latency_ms: rawResults.localprobe.tcp_latency_ms ?? null,
        nameservers: rawResults.localprobe.nameservers || [],
        resolved_endpoints: rawResults.localprobe.resolved_endpoints || []
      }
    },
    telemetry: performanceMetrics,
    generated_at: startTime
  };

  // Compute posture drift & time-travel diff
  report.drift = computePostureDrift(report);

  // Auto-enrich with compliance frameworks (SOC 2, PCI-DSS, CISA BOD 18-01) & CISA KEV
  enrichWithComplianceAndThreats(report);

  // Generate autonomous remediation playbook
  report.playbook = generateRemediationPlaybook(report);

  // Generate attack surface relationship graph
  report.graph = generateAttackSurfaceGraph(report);

  // Persist snapshot to history
  saveScanSnapshot(report);

  return report;
}
