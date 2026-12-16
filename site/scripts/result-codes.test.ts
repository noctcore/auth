// Ties the result code pages to the package catalogue: the troubleshooting
// page has one generated row per code (src/components/reference/result-codes.ts),
// each audit reason a row names is one the package source writes, the pages
// render the tables, and the translation guide names exactly the codes the
// catalogue marks enumeration-safe.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'bun:test';
import { RESULT_CODES } from '../../packages/auth/src/shared/result-codes';
import {
  auditReasons,
  literalOf,
  matches,
  shapeOf,
} from '../../packages/auth/tests/attacks/audit-reasons';
import { codeRowId, troubleshooting } from '../src/components/reference/result-codes';
import { REPO, SITE } from './learn-checks';

const DOCS = join(SITE, 'src/content/docs');
const doc = (path: string) => readFileSync(join(DOCS, path), 'utf8');

const codes = Object.keys(RESULT_CODES).sort();

describe('result codes on the troubleshooting page', () => {
  it('has exactly one row per catalogued code', () => {
    expect(Object.keys(troubleshooting).sort()).toEqual(codes);
  });

  it(
    'names only audit reasons the package writes, read from its types',
    () => {
      // The walk of attack A211: every reason a failure can carry, as a
      // literal or a pattern (`rate_limited:<door>` is filled in at run time).
      const { patterns } = auditReasons();
      const unknown = Object.entries(troubleshooting).flatMap(([code, row]) =>
        [...row.reasons.matchAll(/`([^`]+)`/gu)]
          .map(([, reason = '']) => reason)
          .filter((reason) => {
            // A `<door>` part stands for any text: the row is right when the
            // walk finds a reason of that shape, written out or as a pattern.
            const parts = reason.split(/<[^>]+>/u);
            const shape = new RegExp(
              `^${parts.map((part) => part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('.+')}$`,
              'u',
            );

            return !patterns.some(
              (pattern) =>
                matches(pattern, reason) ||
                shape.test(literalOf(pattern) ?? '') ||
                shapeOf(pattern) === parts.join('*'),
            );
          })
          .map((reason) => `${code}: ${reason}`),
      );

      expect(unknown).toEqual([]);
    },
    60_000,
  );

  it('gives every row a cause and a fix, and links only to anchors the page has', () => {
    const page = doc('start/troubleshooting.mdx');
    const anchors = new Set([...page.matchAll(/<a id="([^"]+)"><\/a>/gu)].map(([, id]) => id));

    for (const [code, row] of Object.entries(troubleshooting)) {
      expect(row.cause.length, code).toBeGreaterThan(20);
      expect(row.fix.length, code).toBeGreaterThan(20);

      for (const [, id] of `${row.cause} ${row.fix}`.matchAll(/\]\(#([^)]+)\)/gu))
        expect(anchors.has(id), `${code} links #${id}`).toBe(true);
    }
  });

  it('renders the generated table under its own heading', () => {
    const page = doc('start/troubleshooting.mdx');

    expect(page).toContain('## Result codes');
    expect(page).toContain('<ResultCodeTable view="troubleshooting" />');
    expect(codeRowId('invalid_token')).toBe('code-invalid-token');
  });
});

describe('the result code reference and the translation guide', () => {
  it('renders the catalogue, the poll errors and the mail events from the source', () => {
    const page = doc('reference/result-codes.mdx');

    expect(page).toContain('<ResultCodeTable view="reference" />');
    expect(page).toContain('<DevicePollTable />');
    expect(page).toContain('<MailEventTable />');
  });

  it('lists exactly the messages the tRPC adapter answers for requests that reach no flow', () => {
    const source = readFileSync(join(REPO, 'packages/auth-trpc/src/errors.ts'), 'utf8');
    const fixed = /const FIXED_MESSAGES[^{]*\{([^}]+)\}/u.exec(source)?.[1] ?? '';
    const sent = [
      ...[...fixed.matchAll(/:\s*'([a-z_]+)'/gu)].map(([, code]) => code),
      ...[...source.matchAll(/message: '([a-z_]+)'/gu)].map(([, code]) => code),
    ].filter((code) => code !== 'internal');
    const page = doc('reference/result-codes.mdx');
    const section = page.slice(page.indexOf('## Codes the adapters add'), page.indexOf('## Device-code'));
    const listed = [...section.matchAll(/^\| `([a-z_]+)`/gmu)].map(([, code]) => code);

    expect(sent.length).toBeGreaterThan(6);
    expect([...listed].sort()).toEqual([...new Set(sent)].sort());
  });

  it('lists exactly the enumeration-safe codes of the catalogue', () => {
    const guide = doc('build/translating.mdx');
    const sentence = /The catalogue marks these codes `enumerationSafe`: ([^.]+)\./u.exec(guide)?.[1];
    const listed = [...(sentence ?? '').matchAll(/`([a-z_]+)`/gu)].map(([, code]) => code).sort();
    const safe = Object.entries(RESULT_CODES)
      .filter(([, entry]) => entry.enumerationSafe)
      .map(([code]) => code)
      .sort();

    expect(listed).toEqual(safe);
  });
});
