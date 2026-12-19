// npm registry access for remediation: which versions exist, what is latest,
// and what a parent package declares it needs.

import fs from 'node:fs';
import path from 'node:path';

const ABBREV = 'application/vnd.npm.install-v1+json';

export function createRegistry({ cacheDir, offline = false } = {}) {
  const dir = path.join(cacheDir, 'registry');
  fs.mkdirSync(dir, { recursive: true });

  async function packument(name) {
    const file = path.join(dir, `${encodeURIComponent(name)}.json`);
    try {
      const cached = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (cached && cached.versions) return cached;
    } catch { /* not cached */ }
    if (offline) return null;
    const res = await fetch(`https://registry.npmjs.org/${name.replace('/', '%2f')}`, { headers: { accept: ABBREV } });
    if (!res.ok) return null;
    const data = await res.json();
    const slim = {
      name,
      'dist-tags': data['dist-tags'] || {},
      versions: Object.fromEntries(
        Object.entries(data.versions || {}).map(([v, rec]) => [v, {
          dependencies: rec.dependencies || {},
          optionalDependencies: rec.optionalDependencies || {},
          deprecated: rec.deprecated || '',
        }]),
      ),
    };
    fs.writeFileSync(file, JSON.stringify(slim));
    return slim;
  }

  return { packument };
}
