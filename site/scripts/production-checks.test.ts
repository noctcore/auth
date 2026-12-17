// Ties the "Going to production" page to the production check catalogue
// (`PRODUCTION_CHECKS` in packages/auth/src/core/production-checks.ts): every
// check but `auth-source` is linked from a checklist line, every check link
// on the page names a check, the page holds the table built from the
// catalogue, and a finding's
// docs link points at the row the table gives that check.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'bun:test';
import {
  PRODUCTION_CHECKS,
  productionCheckDocs,
  type ProductionCheckId,
} from '../../packages/auth/src/core/production-checks';
import { productionCheckLines } from '../src/components/reference/production-check-lines';
import { productionCheckTable } from '../src/components/reference/production-check-table';
import { SITE } from './learn-checks';

const PAGE = readFileSync(join(SITE, 'src/content/docs/start/going-to-production.mdx'), 'utf8');
const ids = Object.keys(PRODUCTION_CHECKS) as ProductionCheckId[];

/** The checklist lines: list items in a section before "Check it at startup". */
const checklist = PAGE.slice(0, PAGE.indexOf('## Check it at startup'))
  .split('\n')
  .filter((line) => line.startsWith('- **'));

/** The check ids a line links, as `[`id`](#check-id)`. */
const linked = (line: string) =>
  [...line.matchAll(/\[`([a-z-]+)`\]\(#check-([a-z-]+)\)/gu)].map(([, text, anchor]) => {
    expect(anchor).toBe(text);

    return text as string;
  });

describe('the production checks on the "Going to production" page', () => {
  it('links every check from a checklist line, except auth-source', () => {
    const onLines = new Set(checklist.flatMap(linked));

    expect([...onLines].sort()).toEqual(ids.filter((id) => id !== 'auth-source').sort());
  });

  it('links only checks that exist', () => {
    for (const id of linked(PAGE)) expect(ids).toContain(id as ProductionCheckId);
  });

  it('holds the table built from the catalogue, whose rows carry the anchors the links use', () => {
    expect(PAGE).toContain(productionCheckTable());

    for (const id of ids) expect(PAGE).toContain(`<a id="check-${id}"></a>`);
  });

  it('gives each finding a docs link to its row on this page', () => {
    for (const id of ids)
      expect(productionCheckDocs(id)).toBe(
        `https://noctcore.github.io/auth/start/going-to-production/#check-${id}`,
      );
  });

  it('points each row back at a section heading of the page', () => {
    const headings = new Set(
      [...PAGE.matchAll(/^## (.+)$/gmu)].map(([, title]) =>
        (title as string).toLowerCase().replace(/[^a-z0-9]+/gu, '-'),
      ),
    );

    for (const id of ids) {
      const anchor = /\(#([a-z-]+)\)/u.exec(productionCheckLines[id])?.[1];

      if (id === 'auth-source') expect(anchor).toBeUndefined();
      else expect(headings).toContain(anchor as string);
    }
  });
});
