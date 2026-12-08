// The shipped disposable-domain list (`@noctcore/auth/disposable-domains`):
// its header matches its content, every entry loads under every built-in
// email policy, the rules cover subdomains as the source intends, and the
// entry is data only: no fetch, and nothing in the core imports it.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  disposableDomainRules,
  disposableDomains,
  disposableDomainsSource,
} from '../../src/disposable-domains';
import { resolveEmailNormalizer, type EmailPolicy } from '../../src/shared/email';
import { resolveEmailDomainPolicy } from '../../src/shared/email-domains';

import { hasLocalFilesAndSockets } from '../runtimes/runtime';

// The tests that read the source tree skip themselves on workerd, which has no
// repository on disk; the list itself is checked on every runtime.
const SRC = fileURLToPath(new URL('../../src/', import.meta.url));
const LIST_FILE = join(SRC, 'disposable-domains', 'list.ts');

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);

    return statSync(path).isDirectory() ? sourceFiles(path) : [path];
  });
}

describe('the disposable-domain list', () => {
  it.skipIf(!hasLocalFilesAndSockets)(
    'states its source, commit, date, count and license, and they match the list',
    () => {
      const header = readFileSync(LIST_FILE, 'utf8').split('*/')[0] ?? '';

      expect(header).toContain(`Source: ${disposableDomainsSource.url}`);

      expect(header).toContain(
        `Commit: ${disposableDomainsSource.commit} (${disposableDomainsSource.date})`,
      );

      expect(header).toContain(`Count: ${disposableDomains.length} domains`);
      expect(header).toContain('License: CC0 1.0 Universal');
      expect(disposableDomainsSource.license).toBe('CC0-1.0');
      expect(disposableDomainsSource.commit).toMatch(/^[0-9a-f]{40}$/u);
      expect(disposableDomains.length).toBeGreaterThan(1_000);
    },
  );

  it('is sorted lowercase host names with no duplicates', () => {
    expect([...disposableDomains].sort()).toEqual(disposableDomains);
    expect(new Set(disposableDomains).size).toBe(disposableDomains.length);
    expect(disposableDomains.every((d) => /^[a-z0-9.-]+\.[a-z0-9-]+$/u.test(d))).toBe(true);
  });

  it('pairs every domain with a rule for its subdomains, and cannot be changed', () => {
    expect(disposableDomainRules).toHaveLength(disposableDomains.length * 2);

    expect(disposableDomainRules.slice(0, 2)).toEqual([
      disposableDomains[0],
      `*.${disposableDomains[0]}`,
    ]);

    expect(Object.isFrozen(disposableDomains)).toBe(true);
    expect(Object.isFrozen(disposableDomainRules)).toBe(true);
    expect(Object.isFrozen(disposableDomainsSource)).toBe(true);
  });

  it.each<EmailPolicy>(['standard', 'ascii', 'unicode'])(
    'loads under the %s policy and denies a listed domain and its subdomains',
    (name) => {
      const emails = resolveEmailNormalizer(name, () => undefined);

      const admits = resolveEmailDomainPolicy({ deny: disposableDomainRules }, emails, () => {
        throw new Error('no policy function here');
      });

      const decide = (address: string) => {
        const verdict = emails(address);

        return verdict.ok && admits(verdict.email);
      };

      expect(decide('a@mailinator.com')).toBe(false);
      expect(decide('a@x.y.mailinator.com')).toBe(false);
      expect(decide('a@example.com')).toBe(true);
      expect(decide('a@xmailinator.example')).toBe(true);
      expect(decide('a@mailinator.com.example.net')).toBe(true);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'is data only: no fetch, and nothing outside its folder imports it',
    () => {
      const own = join(SRC, 'disposable-domains');

      for (const file of sourceFiles(own))
        expect(readFileSync(file, 'utf8')).not.toMatch(/\bfetch\s*\(|from 'node:/u);

      const importers = sourceFiles(SRC).filter(
        (file) =>
          !file.startsWith(own) && /disposable-domains['/]/u.test(readFileSync(file, 'utf8')),
      );

      expect(importers).toEqual([]);
    },
  );
});
