import { cli, Strategy } from '@agentrhq/webcmd/registry';
import { runPerimeterScan } from '../core/orchestrator.js';

cli({
  site: 'perimeter',
  name: 'scan',
  description: 'Execute an orchestrated attack-surface audit correlating signals across 7 public adapters with explainable risk scoring',
  access: 'read',
  example: 'webcmd perimeter scan example.com --confirm-ownership -f json',
  strategy: Strategy.PUBLIC,
  browser: false,
  args: [
    { name: 'domain', type: 'string', required: true, help: 'Target domain to audit' },
    { name: 'confirm-ownership', type: 'boolean', default: false, help: 'Explicitly confirm permission to scan this domain' },
    { name: 'format', type: 'string', choices: ['json', 'table', 'compact'], default: 'json', help: 'Output format' }
  ],
  columns: [
    'domain',
    'risk_score',
    'grade',
    'risk_level',
    'correlated_findings',
    'score_breakdown',
    'raw',
    'telemetry'
  ],
  func: async (kwargs) => {
    const domain = kwargs.domain || kwargs._?.[0];
    return await runPerimeterScan(domain, kwargs);
  }
});
