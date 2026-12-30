import {readFileSync, writeFileSync} from 'node:fs';
const packages = ['react', 'react-dom', 'scheduler'];
const notices = packages.map(name => {
  const pkg = JSON.parse(readFileSync(`node_modules/${name}/package.json`, 'utf8'));
  return `${name} ${pkg.version}\n${readFileSync(`node_modules/${name}/LICENSE`, 'utf8')}`;
}).join('\n\n');
writeFileSync('../src/koios_sentinel/web/THIRD_PARTY_NOTICES.txt', notices);
