// Ties the result code pages to the package catalogue: the troubleshooting
// page has one generated row per code (src/components/reference/result-codes.ts),
// each row names only audit reasons the A211 walk of the package source
// pairs with its code, and every one it pairs (re-coding followed), less a
// reviewed list of pairs no path answers (the walk over-approximates), the pages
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
  type ReasonPattern,
  shapeOf,
} from '../../packages/auth/tests/attacks/audit-reasons';
import {
  codeRowId,
  troubleshooting,
  type TroubleshootingRow,
} from '../src/components/reference/result-codes';
import { REPO, SITE } from './learn-checks';

const DOCS = join(SITE, 'src/content/docs');
const doc = (path: string) => readFileSync(join(DOCS, path), 'utf8');

const codes = Object.keys(RESULT_CODES).sort();

/**
 * Pairs the walk makes that no path of the source answers. The walk is an
 * over-approximation: it reads a reason from its declared type and does not
 * follow `if` conditions, so a reason can be paired with a code its own path
 * never reaches. Each entry here was checked by reading that path; a row
 * must leave it out, and an entry the walk no longer makes fails the test.
 * `*` in `reason` matches any text (the walk's `*` too).
 */
const NOT_ANSWERED: readonly { code: string; reason: string; why: string }[] = [
  {
    code: 'account_locked',
    reason: 'account_ip_budget',
    why: 'login.ts gateRefusal answers account_locked only for a gate with `lock`; throttle.ts gateLogin returns the per-address budget refusal without one, so it is always invalid_credentials',
  },
  {
    code: 'invalid_second_factor',
    reason: 'disabled_account',
    why: 'only confirmPending returns it: verifyChallenge sends it to disabledSignIn (an enrollment challenge always names its user), confirmEnrollment answers it session_expired, and checkProof (stepUp) never returns it',
  },
  ...['challenge_*', 'client_mismatch', 'enrollment_required', 'device_not_trusted'].map(
    (cause) => ({
      code: 'invalid_second_factor',
      reason: `*_second_factor_${cause}`,
      why: 'the prefixed reasons come from checkProof called with `blocked: null` (two-factor hooks demandProof, verifyProof): it returns only factor_locked, no_factor, malformed_recovery_code, wrong_recovery_code, wrong_code and code_replayed',
    }),
  ),
  ...['no_pending_enrollment', 'enrollment_race', 'disabled_account'].map((cause) => ({
    code: 'invalid_second_factor',
    reason: `*_second_factor_${cause}`,
    why: 'the prefixed reasons come from checkProof, never from confirmPending, the only place that returns this cause (two-factor hooks demandProof, verifyProof)',
  })),
  // A redemption status read from its declared type: tokens/one-time-tokens.ts
  // peekLink answers only unknown, expired or valid, redeemLink only unknown,
  // consumed, expired or valid; exhausted and mismatch come only from redeemCode.
  ...['exhausted', 'mismatch'].map((status) => ({
    code: 'invalid_token',
    reason: `email_revert_${status}`,
    why: 'email-change.ts revertEmailChange reads the status from peekLink and finishRevert from redeemLink, neither of which answers it',
  })),
  ...['exhausted', 'mismatch'].map((status) => ({
    code: 'invalid_token',
    reason: `grant_${status}`,
    why: 'api-keys/create.ts createFromGrant reads the status from redeemLink, which never answers it',
  })),
  ...['consumed', 'exhausted', 'mismatch'].map((status) => ({
    code: 'invalid_token',
    reason: `reset_${status}`,
    why: 'password-reset.ts inspectPasswordReset and resetPassword read the status from peekLink, which never answers it',
  })),
  ...['exhausted', 'mismatch'].map((status) => ({
    code: 'invalid_token',
    reason: `reset_lost_race_${status}`,
    why: 'password-reset.ts resetPassword reads the lost race status from redeemLink, which never answers it',
  })),
  {
    code: 'oauth_failed',
    reason: 'state_exhausted',
    why: 'oauth/callback.ts finish reads the state status from redeemLink, which never answers exhausted',
  },
];

describe('result codes on the troubleshooting page', () => {
  it('has exactly one row per catalogued code', () => {
    expect(Object.keys(troubleshooting).sort()).toEqual(codes);
  });

  // The walk of attack A211, once: every reason a failure can carry, as a
  // literal or a pattern (`rate_limited:<door>` is filled in at run time),
  // with each result code a flow answers it under.
  let walk: ReturnType<typeof auditReasons> | undefined;
  const walked = () => (walk ??= auditReasons());

  /** The reasons a row names: its code spans, a `<...>` part standing for any text. */
  const named = (row: TroubleshootingRow) =>
    [...row.reasons.matchAll(/`([^`]+)`/gu)].map(([, reason = '']) => {
      const parts = reason.split(/<[^>]+>/u);
      const escaped = parts.map((part) => part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'));

      return {
        reason,
        shape: parts.join('*'),
        /** Matches a reason the row stands for. */
        some: new RegExp(`^${escaped.join('.+')}$`, 'u'),
        /** Matches the row with any text in its `<...>` parts. */
        any: new RegExp(`^${escaped.join('[^]*')}$`, 'u'),
      };
    });

  /** A pair's reason as text: a run of anything is a character no named text holds. */
  const textOf = (pattern: ReasonPattern) =>
    pattern.parts.map((part) => (typeof part === 'string' ? part : '\u0000')).join('');

  const glob = (reason: string) =>
    new RegExp(
      `^${reason
        .split('*')
        .map((part) => part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'))
        .join('[^]*')}$`,
      'u',
    );

  /** Whether a reviewed entry of NOT_ANSWERED leaves this pair out. */
  const excluded = (code: string, pattern: ReasonPattern) =>
    NOT_ANSWERED.some((entry) => entry.code === code && glob(entry.reason).test(shapeOf(pattern)));

  /**
   * The reasons the walk pairs with each code, less the reviewed pairs no
   * path answers, and the codes a hook's refusal is re-coded to.
   */
  const carried = () => {
    const byCode = new Map<string, ReasonPattern[]>();
    const hooked = new Set<string>();

    for (const pair of walked().pairs) {
      if (pair.code === undefined) continue;

      if (!pair.reason) hooked.add(pair.code);
      else if (!excluded(pair.code, pair.reason))
        byCode.set(pair.code, [...(byCode.get(pair.code) ?? []), pair.reason]);
    }

    return { byCode, hooked };
  };

  it('pairs every reason the package writes with the codes it is answered under', () => {
    const { pairs, unpaired } = walked();

    expect(unpaired).toEqual([]);
    // A reason the walk can name is never answered at a code it cannot:
    // only a hook's own refusal leaves the code to the hook.
    expect(pairs.filter((pair) => pair.code === undefined && pair.reason)).toEqual([]);
    expect(pairs.length).toBeGreaterThan(400);
  }, 60_000);

  it('leaves out only pairs the walk makes, each one reviewed', () => {
    const stale = NOT_ANSWERED.filter(
      (entry) =>
        !walked().pairs.some(
          (pair) =>
            pair.code === entry.code &&
            pair.reason !== undefined &&
            glob(entry.reason).test(shapeOf(pair.reason)),
        ),
    ).map((entry) => `${entry.code}: ${entry.reason}`);

    expect(stale).toEqual([]);

    for (const entry of NOT_ANSWERED) expect(entry.why.length, entry.reason).toBeGreaterThan(40);
  }, 60_000);

  it("names only audit reasons the walk pairs with the row's code, and no reviewed exclusion", () => {
    const { byCode } = carried();
    const unknown = Object.entries(troubleshooting).flatMap(([code, row]) => {
      const paired = byCode.get(code) ?? [];
      const texts = new Set(paired.map(textOf));

      return named(row).flatMap(({ reason, some, any, shape }) => {
        // The walk finds a reason of that shape under this code, written
        // out or as a pattern.
        const found = paired.some(
          (pattern) =>
            matches(pattern, reason) ||
            some.test(literalOf(pattern) ?? '') ||
            shapeOf(pattern) === shape,
        );

        if (!found) return [`${code}: ${reason}`];

        if (!reason.includes('<')) return [];

        // A `<...>` part stands for every reason it can match: each one the
        // walk pairs with any code must be paired with this one.
        return walked()
          .pairs.flatMap((pair) => (pair.reason ? [textOf(pair.reason)] : []))
          .filter((text) => any.test(text) && !texts.has(text))
          .map((text) => `${code}: ${reason} also matches ${text.replaceAll('\u0000', '*')}`);
      });
    });

    expect([...new Set(unknown)]).toEqual([]);
  }, 60_000);

  it("names every audit reason the walk pairs with the row's code", () => {
    const { byCode, hooked } = carried();
    const missing = Object.entries(troubleshooting).flatMap(([code, row]) => {
      const listed = named(row);
      // Every string the reason can be is one a named reason stands for:
      // a pattern's run of anything is a character no named text holds,
      // so it can only fall in a `<...>` part.
      const left = (byCode.get(code) ?? [])
        .map(textOf)
        .filter((text) => !listed.some(({ any }) => any.test(text)))
        .map((text) => `${code}: ${text.replaceAll('\u0000', '*')}`);

      return hooked.has(code) && !row.reasons.includes('a hook refusal')
        ? [...left, `${code}: a hook refusal`]
        : left;
    });

    expect([...new Set(missing)]).toEqual([]);
  }, 60_000);

  it('gives every named reason fixed text, not only a part filled in at run time', () => {
    const bare = Object.entries(troubleshooting).flatMap(([code, row]) =>
      named(row)
        .filter(({ shape }) => shape.replaceAll('*', '').replaceAll('_', '').length < 3)
        .map(({ reason }) => `${code}: ${reason}`),
    );

    expect(bare).toEqual([]);
  });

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
    const section = page.slice(
      page.indexOf('## Codes the adapters add'),
      page.indexOf('## Device-code'),
    );
    const listed = [...section.matchAll(/^\| `([a-z_]+)`/gmu)].map(([, code]) => code);

    expect(sent.length).toBeGreaterThan(6);
    expect([...listed].sort()).toEqual([...new Set(sent)].sort());
  });

  it('lists exactly the enumeration-safe codes of the catalogue', () => {
    const guide = doc('build/translating.mdx');
    const sentence = /The catalogue marks these codes `enumerationSafe`: ([^.]+)\./u.exec(
      guide,
    )?.[1];
    const listed = [...(sentence ?? '').matchAll(/`([a-z_]+)`/gu)].map(([, code]) => code).sort();
    const safe = Object.entries(RESULT_CODES)
      .filter(([, entry]) => entry.enumerationSafe)
      .map(([code]) => code)
      .sort();

    expect(listed).toEqual(safe);
  });
});
