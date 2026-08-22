#!/usr/bin/env node

/**
 * Model Context Protocol (MCP) Server for Perimeter
 * Exposes Perimeter security scanning and correlation tools to AI agents (Claude, Cursor, Antigravity).
 */

import { runPerimeterScan } from './core/orchestrator.js';
import { checkHeaders } from './adapters/headers.js';
import { fetchShodanInternetDB } from './adapters/shodan.js';
import { checkEmailAuth } from './adapters/emailauth.js';
import { probeTls } from './adapters/sslabs.js';
import { getDomainHistory, computePostureDrift } from './core/history.js';
import { generateRemediationPlaybook } from './core/playbook.js';

const MCP_TOOLS = [
  {
    name: 'perimeter_scan',
    description: 'Execute an orchestrated attack-surface audit correlating signals across 7 public adapters with explainable 0-100 risk score',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Target domain to audit (e.g. example.com)' },
        confirm_ownership: { type: 'boolean', description: 'Confirm authorization to scan domain', default: true }
      },
      required: ['domain']
    }
  },
  {
    name: 'perimeter_remediation_playbook',
    description: 'Generate drop-in configuration snippets (NGINX, Cloudflare DNS, Apache, Caddy, Terraform) to fix discovered security issues',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Target domain' }
      },
      required: ['domain']
    }
  },
  {
    name: 'perimeter_history_drift',
    description: 'Get historical scan snapshots and calculate score regression/improvement drift over time for a domain',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Target domain' }
      },
      required: ['domain']
    }
  },
  {
    name: 'perimeter_headers_check',
    description: 'Audit HTTP security headers (HSTS, CSP, X-Frame-Options) and extract external JavaScript origins',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Target domain' }
      },
      required: ['domain']
    }
  },
  {
    name: 'perimeter_shodan_ports',
    description: 'Query Shodan InternetDB for open network ports, database exposures, and CVEs',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Target domain' }
      },
      required: ['domain']
    }
  }
];

// Simple JSON-RPC standard stdio handler for MCP
async function handleMcpRequest(request) {
  const { id, method, params } = request;

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS }
    };
  }

  if (method === 'tools/call') {
    const { name, arguments: args } = params;

    try {
      let result;
      if (name === 'perimeter_scan') {
        result = await runPerimeterScan(args.domain, { confirmOwnership: args.confirm_ownership ?? true });
      } else if (name === 'perimeter_remediation_playbook') {
        const report = await runPerimeterScan(args.domain, { confirmOwnership: true });
        result = generateRemediationPlaybook(report);
      } else if (name === 'perimeter_history_drift') {
        const report = await runPerimeterScan(args.domain, { confirmOwnership: true });
        result = computePostureDrift(report);
      } else if (name === 'perimeter_headers_check') {
        result = await checkHeaders(args.domain, { confirmOwnership: true });
      } else if (name === 'perimeter_shodan_ports') {
        result = await fetchShodanInternetDB(args.domain, { confirmOwnership: true });
      } else {
        throw new Error(`Unknown tool: ${name}`);
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            { type: 'text', text: JSON.stringify(result, null, 2) }
          ]
        }
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32603, message: err.message }
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}

// Standalone execution test
if (process.argv.includes('--list-tools')) {
  console.log(JSON.stringify(MCP_TOOLS, null, 2));
} else {
  // Read JSON-RPC lines from stdin
  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => {
    buffer += chunk;
    const lines = buffer.split('\n');
    buffer = lines.pop();

    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const req = JSON.parse(line);
        handleMcpRequest(req).then(res => {
          process.stdout.write(JSON.stringify(res) + '\n');
        });
      } catch (e) {
        // Ignore malformed JSON
      }
    }
  });
}
