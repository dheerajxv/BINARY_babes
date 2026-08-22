/**
 * Attack-Surface Relationship Graph Generator for Perimeter
 * Computes nodes and links representing the target infrastructure hierarchy and risk paths.
 */

export function generateAttackSurfaceGraph(report) {
  if (!report) return { nodes: [], links: [] };

  const domain = report.domain || 'example.com';
  const nodes = [];
  const links = [];

  // 1. Root Domain Node
  nodes.push({
    id: `domain:${domain}`,
    label: domain,
    type: 'root',
    category: 'Target Domain',
    score: report.risk_score,
    grade: report.grade,
    radius: 28,
    color: report.risk_score >= 80 ? '#10B981' : report.risk_score >= 60 ? '#F59E0B' : '#EF4444'
  });

  // 2. Subdomain Nodes (CT Logs)
  const subdomains = report.raw?.subdomains?.subdomains || [];
  const staleSubs = report.raw?.subdomains?.stale_subdomains || [];

  (subdomains.slice(0, 8)).forEach((sub, idx) => {
    const isStale = staleSubs.includes(sub);
    const subNodeId = `sub:${sub}`;
    nodes.push({
      id: subNodeId,
      label: sub,
      type: 'subdomain',
      category: isStale ? 'Stale Shadow Asset' : 'Active Subdomain',
      radius: 18,
      color: isStale ? '#F59E0B' : '#818CF8'
    });
    links.push({
      source: `domain:${domain}`,
      target: subNodeId,
      label: isStale ? 'Dangling Cert' : 'Subdomain',
      type: isStale ? 'warning' : 'structure'
    });
  });

  // 3. Resolved IP Endpoints
  const targetIp = report.raw?.ports?.target_ip || report.raw?.local_probe?.resolved_endpoints?.[0]?.address;
  if (targetIp) {
    const ipNodeId = `ip:${targetIp}`;
    nodes.push({
      id: ipNodeId,
      label: targetIp,
      type: 'ip',
      category: 'Resolved Host Endpoint',
      radius: 20,
      color: '#06B6D4'
    });
    links.push({
      source: `domain:${domain}`,
      target: ipNodeId,
      label: 'DNS A Record',
      type: 'resolution'
    });

    // 4. Open Ports
    const openPorts = report.raw?.ports?.open_ports || [];
    const sensitive = report.raw?.ports?.sensitive || [];

    openPorts.slice(0, 6).forEach(port => {
      const isSensitive = sensitive.some(s => s.port === port);
      const portNodeId = `port:${targetIp}:${port}`;
      nodes.push({
        id: portNodeId,
        label: `Port ${port}`,
        type: 'port',
        category: isSensitive ? 'Sensitive Service Exposure' : 'Open Port',
        radius: 14,
        color: isSensitive ? '#EF4444' : '#38BDF8'
      });
      links.push({
        source: ipNodeId,
        target: portNodeId,
        label: `TCP ${port}`,
        type: isSensitive ? 'critical' : 'service'
      });
    });
  }

  // 5. Correlated Compound Risk Nodes
  const correlated = report.correlated_findings || [];
  correlated.forEach((c, idx) => {
    const riskNodeId = `risk:${idx}`;
    nodes.push({
      id: riskNodeId,
      label: c.type.replace(/_/g, ' ').toUpperCase(),
      type: 'risk',
      category: 'Correlated Compound Risk',
      severity: c.severity,
      detail: c.detail,
      radius: 16,
      color: c.severity === 'high' || c.severity === 'critical' ? '#EF4444' : '#F59E0B'
    });
    links.push({
      source: `domain:${domain}`,
      target: riskNodeId,
      label: 'Compound Risk',
      type: 'risk_link'
    });
  });

  // 6. External Script Origins
  const externalScripts = report.raw?.headers?.external_scripts || [];
  externalScripts.slice(0, 4).forEach((scriptHost, idx) => {
    const scriptNodeId = `script:${scriptHost}`;
    nodes.push({
      id: scriptNodeId,
      label: scriptHost,
      type: 'script',
      category: '3rd-Party Script Origin',
      radius: 14,
      color: '#10B981'
    });
    links.push({
      source: `domain:${domain}`,
      target: scriptNodeId,
      label: 'Loads JS',
      type: 'dependency'
    });
  });

  return {
    domain,
    node_count: nodes.length,
    link_count: links.length,
    nodes,
    links
  };
}
