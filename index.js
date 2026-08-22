#!/usr/bin/env node

// Import all adapters to ensure registration with webcmd registry
import './adapters/headers.js';
import './adapters/crtsh.js';
import './adapters/shodan.js';
import './adapters/emailauth.js';
import './adapters/sslabs.js';
import './adapters/hibp.js';
import './adapters/localprobe.js';
import './adapters/perimeter.js';

import { runPerimeterScan } from './core/orchestrator.js';
import { formatTerminalReport } from './utils/formatters.js';

export { runPerimeterScan } from './core/orchestrator.js';
export { checkHeaders } from './adapters/headers.js';
export { fetchCrtShSubdomains } from './adapters/crtsh.js';
export { fetchShodanInternetDB } from './adapters/shodan.js';
export { checkEmailAuth } from './adapters/emailauth.js';
export { probeTls } from './adapters/sslabs.js';
export { checkBreachExposure } from './adapters/hibp.js';
export { performLocalProbe } from './adapters/localprobe.js';

// CLI entry point when executed directly
const isDirectExecution = process.argv[1] && (
  process.argv[1].endsWith('index.js') || 
  process.argv[1].includes('BINARY_babes')
);

if (isDirectExecution && process.argv.length > 2) {
  const args = process.argv.slice(2);
  const domain = args.find(a => !a.startsWith('-')) || 'example.com';
  const confirmOwnership = args.includes('--confirm-ownership') || args.includes('-c');
  const asJson = args.includes('--json') || args.includes('-f') && args.includes('json');

  runPerimeterScan(domain, { confirmOwnership }).then(report => {
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatTerminalReport(report));
    }
  }).catch(err => {
    console.error('Scan failed:', err);
    process.exit(1);
  });
}
