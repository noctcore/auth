/* eslint-disable @typescript-eslint/no-unsafe-assignment -- asymmetric matchers are typed any */
// Pins the corners of the device-code plugin that the flow tests leave open:
// the exact failure codes and reasons, the audit rows and their data, the
// edges of every limit, the shape of what start, lookup and poll answer, and
// the messages of the option checks.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { sha256Hex } from '../../src/crypto/hash';
import { apiKeys } from '../../src/plugins/api-keys';
import {
  deviceCode,
  normalizeUserCode,
  type DeviceCodeOptions,
} from '../../src/plugins/device-code';
import { grantToken, newUserCode, USER_CODE_ALPHABET } from '../../src/plugins/device-code/codes';
import { AuthCore } from '../../src/core/auth-core';
import { MemoryApiKeyStore, MemoryTokenStore } from '../../src/testing';
import { BROWSER_IP, CLIENT, cliMeta, deviceApp, meta, VERIFY } from './setup';

afterEach(() => {
  vi.restoreAllMocks();
});

const base = (overrides: Partial<DeviceCodeOptions> = {}): DeviceCodeOptions => ({
  store: new MemoryTokenStore(),
  verificationUri: VERIFY,
  clients: { [CLIENT]: { name: 'Acme CLI' } },
  credential: { kind: 'session' },
  ...overrides,
});

const rows = (t: ReturnType<typeof deviceApp>, type: string) =>
  t.audit.events.filter((e) => e.type === type);

describe('device code: user code corners', () => {
  it('skips a byte equal to or above the unbiased limit, and keeps the one just under it', () => {
    const first = (byte: number, rest: number) => {
      let draws = 0;

      return newUserCode((bytes) => {
        draws++;
        bytes.fill(rest);

        if (draws === 1) bytes[0] = byte;
      });
    };

    const at = (index: number) => USER_CODE_ALPHABET[index] ?? '';

    // 250 and 248 are drawn again, so the first character comes from the next byte.
    expect(first(250, 0)).toBe(at(0).repeat(9));
    expect(first(248, 1)).toBe(at(1).repeat(9));
    // 247 is the last byte kept.
    expect(first(247, 1)).toBe(at(247 % 31) + at(1).repeat(8));
  });

  it('reads a code padded to 32 characters, and refuses one at 33', () => {
    expect(normalizeUserCode(`ABCDEFGHJ${' '.repeat(23)}`)).toBe('ABCDEFGHJ');
    expect(normalizeUserCode(`ABCDEFGHJ${' '.repeat(24)}`)).toBeNull();
  });

  it('derives the grant token from the client and the device code', () => {
    expect(grantToken('cli', 'abc')).toBe(sha256Hex('device-grant:cli:abc'));
    expect(grantToken('cli', 'abc')).not.toBe(grantToken('cli', 'abd'));
    expect(grantToken('cli', 'abc')).not.toBe(grantToken('other', 'abc'));
  });

  it('keys the stored user code under its own purpose', async () => {
    const t = deviceApp();
    const hashed = vi.spyOn(AuthCore.prototype, 'keyedHash');

    await t.start();

    expect(hashed).toHaveBeenCalledWith('device-user-code', expect.any(String));
  });
});

describe('device code: start answers and refusals', () => {
  const go = (t: ReturnType<typeof deviceApp>, input: Record<string, unknown>) =>
    t.auth.deviceCode.start({
      clientId: CLIENT,
      deviceName: 'box',
      scopes: [],
      meta: cliMeta(),
      ...input,
    } as never);

  it('refuses with the forbidden code and the reason of each check', async () => {
    const t = deviceApp({ plugin: { startsPerIp: { limit: 100, window: '15m' } } });

    expect(await go(t, { clientId: 'nobody' })).toMatchObject({
      code: 'forbidden',
      reason: 'unknown_client',
    });

    expect(await go(t, { clientId: 42 })).toMatchObject({ reason: 'unknown_client' });

    for (const deviceName of ['', '   ', 'a\u0001b', 42, undefined, 'x'.repeat(65)])
      expect(await go(t, { deviceName })).toMatchObject({
        code: 'forbidden',
        reason: 'invalid_device_name',
      });

    for (const scopes of ['repo:read', [1], [null], {}])
      expect(await go(t, { scopes })).toMatchObject({
        code: 'forbidden',
        reason: 'invalid_scopes',
      });

    expect(await go(t, { scopes: ['deploy'] })).toMatchObject({
      code: 'forbidden',
      reason: 'unknown_scope',
    });

    const reasons = rows(t, 'device_code.refused').map((e) => e.reason);

    expect(reasons).toContain('unknown_client');
    expect(reasons).toContain('invalid_device_name');
    expect(reasons).toContain('invalid_scopes');
    expect(reasons).toContain('unknown_scope');
  });

  it('takes a device name of exactly 64 characters and stores it trimmed', async () => {
    const t = deviceApp();
    const owner = await t.user();

    expect(await go(t, { deviceName: 'd'.repeat(64) })).toMatchObject({ ok: true });

    const started = await t.start({ deviceName: '  build box  ' });

    expect(
      await t.auth.deviceCode.lookup({
        session: owner.session,
        userCode: started.userCode,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true, value: { deviceName: 'build box' } });
  });

  it('writes the scopes of a start into its audit row, joined by a space', async () => {
    const t = deviceApp();

    await t.start({ scopes: ['repo:read', 'repo:write'] });

    expect(rows(t, 'device_code.started').at(-1)).toMatchObject({
      data: { client: CLIENT, scopes: 'repo:read repo:write' },
    });
  });

  it('keeps at most 256 characters of the user agent', async () => {
    const t = deviceApp();
    const owner = await t.user();

    const started = await t.start({ meta: { ip: '198.51.100.20', userAgent: 'a'.repeat(300) } });

    const view = await t.auth.deviceCode.lookup({
      session: owner.session,
      userCode: started.userCode,
      meta: meta(),
    });

    expect(view.ok && view.value.startedFrom.userAgent).toBe('a'.repeat(256));
  });

  it('keeps the user agent storable: a lone surrogate or a NUL reads as U+FFFD, a cut drops a split pair', async () => {
    const t = deviceApp();
    const owner = await t.user();

    const view = async (userAgent: string) => {
      const started = await t.start({ meta: { ip: '198.51.100.20', userAgent } });

      const found = await t.auth.deviceCode.lookup({
        session: owner.session,
        userCode: started.userCode,
        meta: meta(),
      });

      return found.ok ? found.value.startedFrom.userAgent : null;
    };

    expect(await view('cli\uD800/1\u0000')).toBe('cli\uFFFD/1\uFFFD');
    // 255 letters, then a pair across the 256th code unit: the pair goes whole.
    expect(await view(`${'a'.repeat(255)}\u{1F600}`)).toBe('a'.repeat(255));
  });

  it('names the key by whole characters when the client and device names run past 100', async () => {
    const t = deviceApp({
      plugin: { clients: { [CLIENT]: { name: 'c'.repeat(60) } } },
    });

    const owner = await t.user();
    // 60 + ' on ' + 35 letters puts an emoji across code units 99 and 100.
    const deviceName = `${'d'.repeat(35)}${'\u{1F600}'.repeat(10)}`;
    const started = await t.start({ deviceName });

    expect(await t.approve(owner, started.userCode)).toMatchObject({ ok: true });

    const polled = await t.poll(started.deviceCode);

    if (!polled.ok || polled.value.kind !== 'api-key') throw new Error('no key');

    expect(polled.value.key.name).toBe(`${'c'.repeat(60)} on ${'d'.repeat(35)}`);
  });

  it('logs the error of a failed locate with its text', async () => {
    const t = deviceApp({
      plugin: {
        locate: () => {
          throw new Error('geo down');
        },
      },
    });

    await t.start();

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        level: 'error',
        details: { error: expect.stringContaining('geo down') },
      }),
    );
  });

  const locationOf = async (answer: unknown) => {
    const t = deviceApp({ plugin: { locate: () => answer as string } });
    const owner = await t.user();
    const started = await t.start();

    const view = await t.auth.deviceCode.lookup({
      session: owner.session,
      userCode: started.userCode,
      meta: meta(),
    });

    return {
      location: view.ok ? view.value.startedFrom.location : 'refused',
      errors: t.lines.filter((l) => l.level === 'error'),
    };
  };

  it('shows a location of text up to 100 characters, trimmed, and none for anything else', async () => {
    expect(await locationOf('  Lisbon  ')).toEqual({ location: 'Lisbon', errors: [] });
    expect(await locationOf('x'.repeat(100))).toEqual({ location: 'x'.repeat(100), errors: [] });
    expect(await locationOf('x'.repeat(101))).toEqual({ location: null, errors: [] });
    expect(await locationOf('')).toEqual({ location: null, errors: [] });
    expect(await locationOf('   ')).toEqual({ location: null, errors: [] });
    expect(await locationOf('a\u0001b')).toEqual({ location: null, errors: [] });
    expect(await locationOf(42)).toEqual({ location: null, errors: [] });
    expect(await locationOf(null)).toEqual({ location: null, errors: [] });
  });

  it('logs no error when there is no locate function', async () => {
    const t = deviceApp({ plugin: { locate: undefined as never } });

    await t.start();

    expect(t.lines.filter((l) => l.level === 'error')).toEqual([]);
  });
});

describe('device code: rate limit answers', () => {
  it('names the site-wide window and carries the wait', async () => {
    const t = deviceApp({
      plugin: {
        approvalsSiteWide: { limit: 1, window: '15m' },
        approvalsPerUser: { limit: 50, window: '15m' },
        approvalsPerIp: { limit: 50, window: '15m' },
      },
    });

    const owner = await t.user();
    const { userCode } = await t.start();
    const look = () => t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() });

    expect(await look()).toMatchObject({ ok: true });

    const limited = await look();

    expect(limited).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:device-approve-site',
    });

    const wait = limited.ok ? 0 : (limited as { retryAfterSeconds?: number }).retryAfterSeconds;

    expect(wait).toBeGreaterThan(0);
    expect(wait).toBeLessThanOrEqual(900);
    expect(rows(t, 'rate_limit.exceeded').at(-1)).toMatchObject({ reason: 'device-approve-site' });
  });
});

describe('device code: sessions and refusal rows', () => {
  it('answers a missing, hand-built or ended session with session_not_active and no user', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start();
    const input = { userCode, meta: meta() };

    for (const session of [undefined, null, 'x', { id: 42 }, { ...owner.session, id: 'nope' }]) {
      expect(await t.auth.deviceCode.lookup({ session: session as never, ...input })).toMatchObject(
        { ok: false, code: 'session_expired', reason: 'session_not_active' },
      );
    }

    const row = rows(t, 'device_code.refused').at(-1);

    expect(row).toMatchObject({ reason: 'session_not_active' });
    expect(row).not.toHaveProperty('userId');
  });

  it('writes the owner into the refusal row of a refused approval', async () => {
    const t = deviceApp();
    const owner = await t.user();

    await t.approve(owner, 'ZZZ-ZZZ-ZZZ');

    expect(rows(t, 'device_code.refused').at(-1)).toMatchObject({
      userId: owner.userId,
      reason: 'user_code_invalid',
    });
  });
});

describe('device code: decisions', () => {
  it('names the scopes of an approval in its audit row', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start({ scopes: ['repo:read', 'repo:write'] });

    await t.approve(owner, userCode);

    expect(rows(t, 'device_code.approved').at(-1)).toMatchObject({
      userId: owner.userId,
      data: { client: CLIENT, scopes: 'repo:read repo:write', sameAddress: false },
    });
  });

  it('answers a deny with the login view and writes its data', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start({ scopes: ['repo:read'] });

    const denied = await t.auth.deviceCode.deny({
      session: owner.session,
      userCode,
      meta: meta(),
    });

    expect(denied).toMatchObject({
      ok: true,
      value: {
        login: {
          client: { id: CLIENT, name: 'Acme CLI' },
          deviceName: 'build-box',
          scopes: ['repo:read'],
          sameAddress: false,
        },
      },
    });

    expect(rows(t, 'device_code.denied').at(-1)).toMatchObject({
      userId: owner.userId,
      data: { login: expect.stringMatching(/^[0-9a-f]{32}$/u), client: CLIENT },
    });
  });

  it('names the key after the client and the device, cut at 100 characters', async () => {
    const name = 'N'.repeat(64);

    const t = deviceApp({ plugin: { clients: { [CLIENT]: { name } } } });
    const owner = await t.user();
    const device = 'd'.repeat(64);
    const { deviceCode: code, userCode } = await t.start({ deviceName: device });

    await t.approve(owner, userCode);

    const polled = await t.poll(code);

    expect(polled).toMatchObject({ ok: true, value: { kind: 'api-key' } });

    expect(polled.ok && polled.value.kind === 'api-key' && polled.value.key.name).toBe(
      `${name} on ${device}`.slice(0, 100),
    );
  });

  it('takes a hook that answers an empty standing, and hands it the session and the meta', async () => {
    const seen: unknown[] = [];

    const t = deviceApp({
      credential: 'session',
      overrides: {
        hooks: {
          sessionStanding: [
            (input) => {
              seen.push(input);

              return {} as never;
            },
          ],
        },
      },
    });

    const owner = await t.user();
    const { userCode } = await t.start();

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: true });

    expect(seen).toHaveLength(1);

    expect(seen[0]).toMatchObject({
      session: { userId: owner.userId },
      meta: { ip: BROWSER_IP },
    });
  });

  it('gives the reason of each second-factor standing', async () => {
    for (const [state, reason] of [
      ['enrollment-only', 'enrollment_only'],
      ['grace', 'enrollment_pending'],
    ] as const) {
      const t = deviceApp({
        credential: 'session',
        overrides: { hooks: { sessionStanding: [() => ({ twoFactor: { state } }) as never] } },
      });

      const owner = await t.user();
      const { userCode } = await t.start();

      expect(await t.approve(owner, userCode)).toMatchObject({
        ok: false,
        code: 'two_factor_enrollment_required',
        reason,
      });
    }
  });

  it('logs the context of an owner that cannot be frozen at the approval and at the poll', async () => {
    const deep = () => {
      let value: Record<string, unknown> = {};

      for (let i = 0; i < 80; i++) value = { inner: value };

      return value;
    };

    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();
    const user = await t.auth.context.users.findById(owner.userId);
    const find = vi.spyOn(t.auth.context.users, 'findById');

    find.mockResolvedValueOnce({ ...user, extra: deep() } as never);
    await t.approve(owner, userCode);

    expect(t.lines.map((l) => l.details)).toContainEqual(
      expect.objectContaining({ context: 'device-code-approve' }),
    );

    const again = await t.start();

    await t.approve(owner, again.userCode);
    find.mockResolvedValueOnce({ ...user, extra: deep() } as never);
    await t.poll(again.deviceCode);

    expect(t.lines.map((l) => l.details)).toContainEqual(
      expect.objectContaining({ context: 'device-code-poll' }),
    );

    expect(code).toBeDefined();
  });
});

describe('device code: poll answers', () => {
  it('answers an unknown code with exactly the error and the reason', async () => {
    const t = deviceApp();
    const { deviceCode: code } = await t.start();

    expect(await t.pollNow('0'.repeat(64))).toStrictEqual({
      ok: false,
      error: 'expired_token',
      reason: 'device_code_unknown',
    });

    expect(await t.pollNow(code.toUpperCase())).toStrictEqual({
      ok: false,
      error: 'expired_token',
      reason: 'device_code_unknown',
    });

    expect(await t.pollNow(code, 'nobody')).toMatchObject({ reason: 'device_code_unknown' });
    expect(await t.pollNow(code, 42 as never)).toMatchObject({ reason: 'device_code_unknown' });
  });

  it('keeps the wait in the pending answer', async () => {
    const t = deviceApp();
    const { deviceCode: code } = await t.start();

    expect(await t.pollNow(code)).toStrictEqual({
      ok: false,
      error: 'authorization_pending',
      reason: 'pending',
      interval: 5,
    });
  });

  it('answers slow_down with a longer wait each time, then ends the login with one audit row', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    expect(await t.pollNow(code)).toMatchObject({ error: 'authorization_pending' });

    for (const interval of [10, 15, 20])
      expect(await t.pollNow(code)).toStrictEqual({
        ok: false,
        error: 'slow_down',
        reason: 'slow_down',
        interval,
      });

    expect(await t.pollNow(code)).toStrictEqual({
      ok: false,
      error: 'access_denied',
      reason: 'polling_too_fast',
    });

    expect(rows(t, 'device_code.refused').at(-1)).toMatchObject({
      reason: 'polling_too_fast',
      data: { login: expect.stringMatching(/^[0-9a-f]{32}$/u), client: CLIENT },
    });

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false });
  });

  it('writes the data of a redeemed login and names the credential kind', async () => {
    for (const credential of ['api-key', 'session'] as const) {
      const t = deviceApp({ credential });
      const owner = await t.user();
      const { deviceCode: code, userCode } = await t.start();

      await t.approve(owner, userCode);
      expect(await t.poll(code)).toMatchObject({ ok: true });

      expect(rows(t, 'device_code.redeemed').at(-1)).toMatchObject({
        userId: owner.userId,
        data: { login: expect.stringMatching(/^[0-9a-f]{32}$/u), client: CLIENT, credential },
      });
    }
  });

  it('writes the data of a login refused at the poll', async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const { deviceCode: code, userCode } = await t.start({ scopes: ['admin'] });

    await t.approve(owner, userCode);
    t.roles.set(owner.userId, 'viewer');
    await t.poll(code);

    expect(rows(t, 'device_code.refused').at(-1)).toMatchObject({
      reason: 'scope_not_permitted',
      data: { login: expect.stringMatching(/^[0-9a-f]{32}$/u), client: CLIENT },
    });
  });

  it('names the reason when the decision was taken, the approving session ended or the owner is gone', async () => {
    const taken = deviceApp({ credential: 'session' });
    const a = await taken.user();
    const first = await taken.start();

    await taken.approve(a, first.userCode);

    vi.spyOn(taken.store, 'consume').mockImplementation(async () => null);

    expect(await taken.poll(first.deviceCode)).toStrictEqual({
      ok: false,
      error: 'expired_token',
      reason: 'decision_taken',
    });

    const ended = deviceApp({ credential: 'session' });
    const b = await ended.user();
    const second = await ended.start();

    await ended.approve(b, second.userCode);
    await ended.auth.sessions.revokeAll({ session: b.session, meta: meta() });

    expect(await ended.poll(second.deviceCode)).toMatchObject({
      error: 'access_denied',
      reason: 'approving_session_ended',
    });

    const gone = deviceApp({ credential: 'session' });
    const c = await gone.user();
    const third = await gone.start();

    await gone.approve(c, third.userCode);
    vi.spyOn(gone.auth.context.users, 'findById').mockResolvedValueOnce(null);

    expect(await gone.poll(third.deviceCode)).toMatchObject({
      error: 'access_denied',
      reason: 'owner_missing',
    });

    expect(rows(gone, 'device_code.refused').at(-1)).toMatchObject({
      userId: c.userId,
      reason: 'owner_missing',
    });
  });
});

describe('device code: configuration messages and edges', () => {
  const settingsError = (options: Partial<DeviceCodeOptions>) => {
    try {
      deviceCode(base(options));
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }

    return '';
  };

  it('names the option in a ttl or an interval that is no duration', () => {
    expect(settingsError({ ttl: 'soon' as never })).toContain('deviceCode: ttl');
    expect(settingsError({ interval: 'soon' as never })).toContain('deviceCode: interval');
  });

  it('takes an interval of 1 and of 60 seconds, and refuses 0 and 2 seconds and a half', () => {
    expect(() => deviceCode(base({ interval: '1s' }))).not.toThrow();
    expect(() => deviceCode(base({ interval: '60s' }))).not.toThrow();
    expect(settingsError({ interval: 0 })).toContain('whole seconds from 1 to 60');
    expect(settingsError({ interval: '2500ms' })).toContain('whole seconds from 1 to 60');
  });

  it('wants locate to be a function when given', () => {
    expect(settingsError({ locate: 'geo' as never })).toContain('deviceCode: locate');
    expect(() => deviceCode(base({ locate: undefined as never }))).not.toThrow();
    expect(() => deviceCode(base({ locate: () => null }))).not.toThrow();
  });

  it('names the rule in each refused throttle option', () => {
    for (const name of ['startsPerIp', 'approvalsPerUser', 'approvalsPerIp', 'approvalsSiteWide']) {
      expect(settingsError({ [name]: { limit: 0, window: '1m' } })).toContain(
        `deviceCode: ${name}.limit must be a positive integer`,
      );

      expect(settingsError({ [name]: { limit: 1, window: 0 } })).toContain(
        `deviceCode: ${name}.window must be positive`,
      );

      expect(settingsError({ [name]: { limit: 1, window: 'soon' } })).toContain(
        `deviceCode: ${name}.window`,
      );
    }
  });

  it('refuses an apiKeys credential that is not the plugin', () => {
    for (const keys of [undefined, null, 'apiKeys', 7, { id: 'other' }, {}])
      expect(
        settingsError({
          credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' } as never,
        }),
      ).toContain('credential.apiKeys must be the apiKeys(...) plugin');
  });

  it('names the option in an expiresIn that is no duration', () => {
    const keys = apiKeys({
      store: new MemoryApiKeyStore(),
      prefix: 'acme',
      scopes: ['a'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    });

    expect(
      settingsError({ credential: { kind: 'api-key', apiKeys: keys, expiresIn: 'soon' } as never }),
    ).toContain('deviceCode: credential.expiresIn');
  });

  it('takes http only on loopback and test hosts, and refuses credentials and fragments in the uri', () => {
    for (const uri of [
      'http://localhost:3000/device',
      'http://127.0.0.1:3000/device',
      'http://app.localhost/device',
      'http://app.test/device',
    ])
      expect(() => deviceCode(base({ verificationUri: uri }))).not.toThrow();

    for (const uri of [
      'http://app.test.example.com/device',
      'http://127.0.0.2/device',
      'http://app.example/device',
      'ftp://app.example/device',
      'ftp://localhost/device',
    ])
      expect(settingsError({ verificationUri: uri })).toContain('must be https');

    for (const uri of [
      'https://user@app.example/device',
      'https://:secret@app.example/device',
      'https://app.example/device#top',
    ])
      expect(settingsError({ verificationUri: uri })).toContain('no credentials or fragment');
  });

  it('holds client ids and names to their limits', () => {
    const accepts = (clients: unknown) =>
      expect(() => deviceCode(base({ clients: clients as never }))).not.toThrow();

    const refuses = (clients: unknown, text: string) =>
      expect(settingsError({ clients: clients as never })).toContain(text);

    accepts({ ['a'.repeat(64)]: { name: 'n' } });
    accepts({ cli: { name: 'n'.repeat(64) } });
    refuses({ ['a'.repeat(65)]: { name: 'n' } }, 'client id');
    refuses({ 'ab!': { name: 'n' } }, 'client id');
    refuses({ cli: null }, 'needs a name');
    refuses({ cli: { name: 5 } }, 'needs a name');
    refuses({ cli: { name: '   ' } }, 'needs a name');
    refuses({ cli: { name: 'n'.repeat(65) } }, 'needs a name');
    refuses({ cli: { name: 'CLI \uD800' } }, 'needs a name');
  });

  it('holds scopes to their pattern and names the option in a list that is none', () => {
    const keys = apiKeys({
      store: new MemoryApiKeyStore(),
      prefix: 'acme',
      scopes: ['a'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    });

    const withScopes = (scopes: unknown) =>
      settingsError({
        credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' } as never,
        scopes: scopes as never,
      });

    expect(withScopes('repo')).toContain('deviceCode: scopes');
    expect(withScopes(['repo!'])).toContain('must be 1 to 64');
    expect(withScopes(['a'.repeat(65)])).toContain('must be 1 to 64');
    expect(withScopes(['a'.repeat(64)])).toBe('');
  });
});

describe('device code: second-factor warning', () => {
  const warnings = (hooks: Record<string, unknown[]>) =>
    deviceApp({ credential: 'session', overrides: { hooks: hooks as never } }).lines.filter(
      (l) => l.level === 'warn' && l.message.startsWith('deviceCode:'),
    );

  it('warns only when password hooks are set and no sensitive-action hook is', () => {
    expect(warnings({ beforePasswordChange: [() => undefined] })).toHaveLength(1);
    expect(warnings({})).toHaveLength(0);

    expect(
      warnings({
        beforePasswordChange: [() => undefined],
        beforeSensitiveAction: [() => undefined],
      }),
    ).toHaveLength(0);

    expect(warnings({ beforeSensitiveAction: [() => undefined] })).toHaveLength(0);
  });
});
