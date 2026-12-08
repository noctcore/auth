import { describe, expect, test } from 'bun:test';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const packagesDir = join(import.meta.dir, '..', '..', 'packages');

/** The `...Store` names a package's `src/index.ts` exports as values. */
function exportedStores(source: string): string[] {
  const names = new Set<string>();
  for (const block of source.matchAll(/export\s*\{([^}]*)\}/g)) {
    for (const part of block[1]!.split(',')) {
      const name = part.trim();
      if (name.startsWith('type ')) continue;
      if (/^\w+Store$/.test(name)) names.add(name);
    }
  }
  return [...names].sort();
}

describe('package READMEs name every exported store', () => {
  for (const dir of readdirSync(packagesDir)) {
    const index = join(packagesDir, dir, 'src', 'index.ts');
    const readme = join(packagesDir, dir, 'README.md');
    if (!existsSync(index) || !existsSync(readme)) continue;
    const stores = exportedStores(readFileSync(index, 'utf8'));
    if (stores.length === 0) continue;

    test(dir, () => {
      const text = readFileSync(readme, 'utf8');
      const missing = stores.filter((name) => !text.includes(name));
      expect(missing).toEqual([]);
    });
  }
});
