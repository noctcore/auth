// Recovery codes under an imported scheme, corner by corner: when the app's hash is
// asked at all, what it may answer, and that a normal code spends nothing imported.
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { Logger } from '../../src';
import { RECOVERY_CODE_PURPOSE } from '../../src/plugins/two-factor/recovery-codes';
import { meta, twoFactorApp, type TwoFactorApp } from './setup';

afterEach(() => {
  vi.restoreAllMocks();
});

async function tryCode(t: TwoFactorApp, code: string) {
  return t.auth.twoFactor.verifyChallenge({
    challenge: (await t.challenged()).challenge,
    proof: { kind: 'recovery-code', code },
    meta: meta(),
  });
}

function logging() {
  const logged: string[] = [];
  const logger: Logger = { warn: () => undefined, error: (message) => void logged.push(message) };

  return { logged, logger };
}

describe('the imported scheme is asked only for input that can be a code', () => {
  it('is not called for an empty or overlong input, and nothing is logged', async () => {
    const hash = vi.fn(() => 'h');
    const { logged, logger } = logging();
    const t = twoFactorApp({ importedRecoveryCodes: { hash } }, { logger });

    await t.enrolled();

    for (const code of ['', 'x'.repeat(65)]) {
      const refused = await tryCode(t, code);

      expect(!refused.ok && refused.reason).toBe('malformed_recovery_code');
    }

    expect(hash).not.toHaveBeenCalled();
    expect(logged).toEqual([]);
  });

  it('logs nothing for a wrong code when no scheme is set', async () => {
    const { logged, logger } = logging();
    const t = twoFactorApp({}, { logger });

    await t.enrolled();
    await tryCode(t, 'abcd-efgh-ijkl');

    expect(logged).toEqual([]);
  });

  it('reads an empty, missing or non-string hash as no match, not as a stored key', async () => {
    for (const answer of ['', null, undefined, 5]) {
      const t = twoFactorApp({ importedRecoveryCodes: { hash: () => answer as never } });

      await t.enrolled();

      const refused = await tryCode(t, 'not a code');

      expect(!refused.ok && refused.reason).toBe('malformed_recovery_code');
    }
  });
});

describe('a normal code beside an imported hash', () => {
  it('spends the normal code only', async () => {
    const t = twoFactorApp({ importedRecoveryCodes: { hash: (code) => `h:${code}` } });
    const { recoveryCodes, userId } = await t.enrolled();
    const code = recoveryCodes[0] ?? '';

    const [stored = ''] = t.auth.context.keyedHashes(
      RECOVERY_CODE_PURPOSE,
      `${userId}:${code.replaceAll('-', '').toLowerCase()}`,
    );

    await t.store.replaceRecoveryCodes(userId, [stored, `imported:h:${code}`]);

    const passed = await tryCode(t, code);

    expect(passed.ok).toBe(true);
    expect(await t.store.countRecoveryCodes(userId)).toBe(1);
  });

  it('makes no extra consumeRecoveryCode call for a wrong non-imported code', async () => {
    const t = twoFactorApp();
    const { recoveryCodes } = await t.enrolled();
    const real = recoveryCodes[0] ?? '';
    const wrong = `${real.slice(0, -1)}${real.endsWith('0') ? '1' : '0'}`;
    const consume = vi.spyOn(t.store, 'consumeRecoveryCode');

    const refused = await tryCode(t, wrong);

    expect(!refused.ok && refused.reason).toBe('wrong_recovery_code');

    const wrongCalls = consume.mock.calls.length;

    consume.mockClear();

    const passed = await tryCode(t, real);

    expect(passed.ok).toBe(true);
    expect(wrongCalls).toBe(consume.mock.calls.length);
  });
});
