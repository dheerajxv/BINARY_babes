import fs from 'fs';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectDir = path.resolve(__dirname, '..');
const userHome = process.env.USERPROFILE || process.env.HOME;
const targetDir = path.join(userHome, '.webcmd', 'clis');

const adapters = [
  { site: 'perimeter', name: 'scan' },
  { site: 'headers', name: 'check' },
  { site: 'crtsh', name: 'subdomains' },
  { site: 'shodan', name: 'ports' },
  { site: 'emailauth', name: 'check' },
  { site: 'sslabs', name: 'scan' },
  { site: 'hibp', name: 'domain-check' },
  { site: 'localprobe', name: 'whois' }
];

for (const a of adapters) {
  const dir = path.join(targetDir, a.site);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  
  const targetAdapterPath = path.join(projectDir, 'adapters', `${a.site}.js`);
  const fileUrl = pathToFileURL(targetAdapterPath).href;
  const wrapperContent = `import '${fileUrl}';\n`;
  
  fs.writeFileSync(path.join(dir, `${a.name}.js`), wrapperContent, 'utf8');
  console.log(`Registered webcmd ${a.site} ${a.name} -> ${fileUrl}`);
}
