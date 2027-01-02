import { describe, expect, it } from 'vitest';
import { createAuth } from '../../src';
import { apiKeys } from '../../src/plugins/api-keys';
import {
  deviceCode,
  formatUserCode,
  normalizeUserCode,
  USER_CODE_ALPHABET,
  USER_CODE_LENGTH,
  type DeviceCodeOptions,
} from '../../src/plugins/device-code';
import { newUserCode } from '../../src/plugins/device-code/codes';
import { cryptoRandom } from '../../src/crypto/random';
import { MemoryApiKeyStore, MemoryTokenStore, memoryStores, plainHasher } from '../../src/testing';
import { BROWSER_IP, CLI_IP, CLIENT, cliMeta, deviceApp, meta, VERIFY } from './setup';

const base = (overrides: Partial<DeviceCodeOptions> = {}): DeviceCodeOptions => ({
  store: new MemoryTokenStore(),
  verificationUri: VERIFY,
  clients: { [CLIENT]: { name: 'Acme CLI' } },
  credential: { kind: 'session' },
  ...overrides,
});

describe('device code: user codes', () => {
  it('draws 9 characters from 31 unambiguous ones: over 40 bits', () => {
    expect(USER_CODE_ALPHABET).toHaveLength(31);
    expect(USER_CODE_ALPHABET).not.toMatch(/[01OIL]/u);
    expect(USER_CODE_LENGTH * Math.log2(USER_CODE_ALPHABET.length)).toBeGreaterThan(40);

    const seen = new Set<string>();

    for (let i = 0; i < 2000; i++) {
      const code = newUserCode(cryptoRandom);

      expect(code).toMatch(/^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{9}$/u);
      seen.add(code);
    }

    expect(seen.size).toBe(2000);
  });

  it('maps every byte below 248 to the alphabet evenly, and draws again above it', () => {
    const counts = new Map<string, number>();

    for (let b = 0; b < 248; b++) {
      const code = newUserCode((bytes) => bytes.fill(b));
      const char = USER_CODE_ALPHABET[b % USER_CODE_ALPHABET.length] ?? '';

      expect(code).toBe(char.repeat(USER_CODE_LENGTH));
      counts.set(char, (counts.get(char) ?? 0) + 1);
    }

    expect(counts.size).toBe(USER_CODE_ALPHABET.length);
    expect(new Set(counts.values())).toEqual(new Set([8]));

    for (let b = 248; b < 256; b++) {
      const draws = [b, b - 248];

      expect(newUserCode((bytes) => bytes.fill(draws.shift() ?? 0))).toBe(
        (USER_CODE_ALPHABET[b - 248] ?? '').repeat(USER_CODE_LENGTH),
      );
    }
  });

  it('is shown in groups of three and read without regard to case, spaces or dashes', () => {
    expect(formatUserCode('ABCDEFGHJ')).toBe('ABC-DEF-GHJ');
    expect(normalizeUserCode('abc-def-ghj')).toBe('ABCDEFGHJ');
    expect(normalizeUserCode(' abc def ghj ')).toBe('ABCDEFGHJ');

    for (const bad of [
      'ABC-DEF-GH0',
      'ABCDEFGHI',
      'ABCDEFGH',
      'ABCDEFGHJK',
      42,
      null,
      'x'.repeat(40),
    ])
      expect(normalizeUserCode(bad)).toBeNull();
  });
});

describe('device code: start', () => {
  it('never gives two live logins one user code, even when both checks ran before either write', async () => {
    // The second and fourth 32-byte draws are the two starts' user codes
    // (the first and third are their device codes): force them equal.
    let draws = 0;

    const random = (bytes: Uint8Array) => {
      if (bytes.length === 32) draws++;

      if (draws === 2 || draws === 4) bytes.fill(7);
      else cryptoRandom(bytes);
    };

    const t = deviceApp({ overrides: { random } });
    const find = t.store.find.bind(t.store);

    // Both starts look before either writes: the lookup finds nothing.
    t.store.find = async (purpose, hash) =>
      purpose === 'device-user-code' ? null : find(purpose, hash);

    const first = await t.start();
    const second = await t.start({ deviceName: 'other-box' });

    t.store.find = find;

    expect(second.userCode).not.toBe(first.userCode);

    const owner = await t.user();

    expect(await t.approve(owner, first.userCode)).toMatchObject({
      ok: true,
      value: { login: { deviceName: 'build-box' } },
    });

    expect(await t.poll(first.deviceCode)).toMatchObject({ ok: true });
  });

  it('answers the codes, the verification page, the expiry and the interval', async () => {
    const t = deviceApp();
    const started = await t.start();

    expect(started).toEqual({
      deviceCode: expect.stringMatching(/^[0-9a-f]{64}$/u) as unknown,
      userCode: expect.stringMatching(
        /^[2-9A-HJKMNP-Z]{3}-[2-9A-HJKMNP-Z]{3}-[2-9A-HJKMNP-Z]{3}$/u,
      ) as unknown,
      verificationUri: VERIFY,
      expiresIn: 600,
      interval: 5,
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'device_code.started',
      data: { client: CLIENT, scopes: 'repo:read' },
    });
  });

  it('stores neither code: only the device code hash and the user code HMAC', async () => {
    const t = deviceApp();
    const started = await t.start();

    const rows = JSON.stringify([
      ...(t.store as unknown as { tokens: Map<string, unknown> }).tokens,
    ]);

    expect(rows).not.toContain(started.deviceCode);
    expect(rows).not.toContain(started.userCode.replace(/-/gu, ''));
    expect(rows).not.toContain(started.userCode);
  });

  it('refuses an unknown client, a bad device name and a scope off the allowlist', async () => {
    const t = deviceApp();

    const go = (input: Record<string, unknown>) =>
      t.auth.deviceCode.start({
        clientId: CLIENT,
        deviceName: 'box',
        scopes: [],
        meta: cliMeta(),
        ...input,
      } as never);

    expect(await go({ clientId: 'nobody' })).toMatchObject({ reason: 'unknown_client' });
    expect(await go({ deviceName: '' })).toMatchObject({ reason: 'invalid_device_name' });
    expect(await go({ deviceName: 'a\nb' })).toMatchObject({ reason: 'invalid_device_name' });

    expect(await go({ deviceName: 'x'.repeat(65) })).toMatchObject({
      reason: 'invalid_device_name',
    });

    // A lone surrogate is not text: the login row's JSON data cannot hold it.
    for (const deviceName of ['box\uD800', '\uDC00box', 'b\uDBFFo\uDBFFx'])
      expect(await go({ deviceName })).toMatchObject({ reason: 'invalid_device_name' });

    expect(await go({ deviceName: 'box \u{1F600}', meta: cliMeta('198.51.100.98') })).toMatchObject(
      { ok: true },
    );

    expect(await go({ scopes: ['deploy'] })).toMatchObject({ reason: 'unknown_scope' });
    expect(await go({ scopes: 'repo:read' })).toMatchObject({ reason: 'invalid_scopes' });
    expect(await go({ scopes: ['repo:read', 'repo:read'] })).toMatchObject({ ok: true });
  });

  it('is closed by default: without a scopes list a start may ask for none', async () => {
    const t = deviceApp({ credential: 'session' });

    expect(
      await t.auth.deviceCode.start({
        clientId: CLIENT,
        deviceName: 'box',
        scopes: ['repo:read'],
        meta: cliMeta(),
      }),
    ).toMatchObject({ ok: false, reason: 'unknown_scope' });
  });

  it('throttles starts per address', async () => {
    const t = deviceApp({ plugin: { startsPerIp: { limit: 2, window: '15m' } } });

    await t.start();
    await t.start();

    await expect(t.start()).rejects.toThrow('rate_limited:device-start-ip');
    expect(await t.start({ meta: cliMeta('198.51.100.99') })).toMatchObject({ interval: 5 });
  });

  it('counts a start for an unknown client, and writes no refusal row once the window is spent', async () => {
    const t = deviceApp({ plugin: { startsPerIp: { limit: 2, window: '15m' } } });

    const unknown = () =>
      t.auth.deviceCode.start({ clientId: 'nobody', deviceName: 'x', meta: cliMeta() });

    expect(await unknown()).toMatchObject({ ok: false, reason: 'unknown_client' });
    expect(await unknown()).toMatchObject({ ok: false, reason: 'unknown_client' });

    const refusals = t.audit.events.filter((e) => e.type === 'device_code.refused').length;

    for (let i = 0; i < 5; i++)
      expect(await unknown()).toMatchObject({ ok: false, code: 'rate_limited' });

    expect(t.audit.events.filter((e) => e.type === 'device_code.refused')).toHaveLength(refusals);
    await expect(t.start()).rejects.toThrow('rate_limited:device-start-ip');
  });

  it('shows no location when locate throws or answers junk, and logs the throw', async () => {
    const thrown = deviceApp({
      plugin: {
        locate: () => {
          throw new Error('geo down');
        },
      },
    });

    const owner = await thrown.user();
    const { userCode } = await thrown.start();

    const view = await thrown.auth.deviceCode.lookup({
      session: owner.session,
      userCode,
      meta: meta(),
    });

    expect(view).toMatchObject({ ok: true, value: { startedFrom: { location: null } } });

    expect(thrown.lines).toContainEqual(
      expect.objectContaining({ message: 'deviceCode: locate failed' }),
    );

    for (const answer of ['a\nb', 'Lisbon\uD800']) {
      const junk = deviceApp({ plugin: { locate: () => answer } });
      const other = await junk.user();
      const started = await junk.start();

      expect(
        await junk.auth.deviceCode.lookup({
          session: other.session,
          userCode: started.userCode,
          meta: meta(),
        }),
      ).toMatchObject({ value: { startedFrom: { location: null } } });
    }
  });
});

describe('device code: lookup', () => {
  it('keeps no user agent for one that is no string instead of throwing', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start({ meta: { ip: CLI_IP, userAgent: 42 as never } });

    const view = await t.auth.deviceCode.lookup({
      session: owner.session,
      userCode,
      meta: meta(BROWSER_IP),
    });

    expect(view).toMatchObject({ ok: true, value: { startedFrom: { userAgent: '' } } });
  });

  it('shows the client, the device, the scopes and where the login started', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start({ scopes: ['repo:read', 'repo:write'] });

    const view = await t.auth.deviceCode.lookup({
      session: owner.session,
      userCode: userCode.toLowerCase(),
      meta: meta(BROWSER_IP),
    });

    expect(view).toEqual({
      ok: true,
      value: {
        client: { id: CLIENT, name: 'Acme CLI' },
        deviceName: 'build-box',
        scopes: ['repo:read', 'repo:write'],
        startedFrom: { ip: CLI_IP, userAgent: 'acme-cli/1.0', location: 'Lisbon, Portugal' },
        sameAddress: false,
        createdAt: new Date(t.clock.now()),
        expiresAt: new Date(t.clock.now() + 600_000),
      },
    });

    const same = await t.auth.deviceCode.lookup({
      session: owner.session,
      userCode,
      meta: meta(CLI_IP),
    });

    expect(same).toMatchObject({ value: { sameAddress: true } });
  });

  it('reads two spellings of the start address as the same address', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start();

    const view = (ip: string) =>
      t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta(ip) });

    expect(await view(`::ffff:${CLI_IP}`)).toMatchObject({ value: { sameAddress: true } });
    expect(await view(`::FFFF:${CLI_IP}`)).toMatchObject({ value: { sameAddress: true } });
    // A neighbouring address is still another address: nothing is grouped here.
    expect(await view('::ffff:198.51.100.21')).toMatchObject({ value: { sameAddress: false } });
  });
});

describe('device code: the whole flow', () => {
  it('signs a CLI in with an API key of the scopes asked for at start', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start({ scopes: ['repo:read', 'repo:write'] });

    expect(await t.poll(code)).toEqual({
      ok: false,
      error: 'authorization_pending',
      reason: 'pending',
      interval: 5,
    });

    const approved = await t.approve(owner, userCode);

    expect(approved).toMatchObject({ ok: true, value: { login: { deviceName: 'build-box' } } });

    const polled = await t.poll(code);

    expect(polled).toMatchObject({
      ok: true,
      value: {
        kind: 'api-key',
        token: expect.stringMatching(/^acme_[0-9a-f]{24}_[0-9a-f]{64}$/u) as unknown,
        key: { name: 'Acme CLI on build-box', scopes: ['repo:read', 'repo:write'] },
      },
    });

    if (!polled.ok || polled.value.kind !== 'api-key') throw new Error('no key');

    const verified = await t.auth.apiKeys.verify({
      headers: { authorization: `Bearer ${polled.value.token}` },
      meta: cliMeta(),
    });

    expect(verified).toMatchObject({ ok: true, value: { user: { id: owner.userId } } });

    expect(t.audit.events.map((e) => e.type)).toEqual(
      expect.arrayContaining([
        'device_code.started',
        'api_key.grant_issued',
        'device_code.approved',
        'api_key.created',
        'device_code.redeemed',
      ]),
    );
  });

  it('signs a CLI in with a session of the approving user', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const polled = await t.poll(code);

    expect(polled).toMatchObject({ ok: true, value: { kind: 'session', userId: owner.userId } });

    if (!polled.ok || polled.value.kind !== 'session') throw new Error('no session');

    const session = await t.sessionOf(polled.value.token);

    expect(session).toMatchObject({ userId: owner.userId, userAgent: 'acme-cli/1.0', ip: CLI_IP });

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'session.created',
        data: { via: 'device-code', rememberMe: false },
      }),
    );
  });

  it('answers access_denied once after a deny, then the code is gone', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    expect(
      await t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: true });

    expect(await t.poll(code)).toMatchObject({
      ok: false,
      error: 'access_denied',
      reason: 'denied',
    });

    expect(await t.poll(code)).toMatchObject({ ok: false, error: 'expired_token' });
    expect(t.audit.events).toContainEqual(expect.objectContaining({ type: 'device_code.denied' }));
  });

  it('expires both codes together after the ttl', async () => {
    const t = deviceApp({ plugin: { ttl: '2m' } });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    t.clock.advance(2 * 60_000);

    expect(await t.pollNow(code)).toMatchObject({ error: 'expired_token' });
    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('answers expired_token for a malformed code or an unknown client', async () => {
    const t = deviceApp();
    const { deviceCode: code } = await t.start();

    for (const bad of [code.toUpperCase(), `${code}0`, '', 42])
      expect(await t.pollNow(bad as never)).toMatchObject({ error: 'expired_token' });

    expect(await t.pollNow(code, 'nobody')).toMatchObject({ error: 'expired_token' });
    expect(await t.pollNow(code, 'other-cli')).toMatchObject({ error: 'expired_token' });
    expect(await t.pollNow(code)).toMatchObject({ error: 'authorization_pending' });
  });

  it('answers access_denied when the grant is refused at the poll', async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const { deviceCode: code, userCode } = await t.start({ scopes: ['admin'] });

    await t.approve(owner, userCode);
    t.roles.set(owner.userId, 'viewer');

    expect(await t.poll(code)).toMatchObject({
      ok: false,
      error: 'access_denied',
      reason: 'scope_not_permitted',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'device_code.refused',
      userId: owner.userId,
      reason: 'scope_not_permitted',
    });
  });

  it('answers access_denied when the session owner is gone at the poll', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);
    await t.stores.users.softDelete(owner.userId);

    expect(await t.poll(code)).toMatchObject({ error: 'access_denied' });
  });
});

describe('device code: approval checks', () => {
  it('checks the session and counts the throttles before refusing a malformed approval', async () => {
    const t = deviceApp({ plugin: { approvalsPerUser: { limit: 2, window: '15m' } } });
    const owner = await t.user();
    const victim = await t.user();
    const { userCode } = await t.start();

    // A hand-built session naming someone else: no row may carry that name.
    const forged = {
      ...owner.session,
      id: 'forged',
      userId: victim.userId,
    } as typeof owner.session;

    const malformed = [
      { session: forged, userCode, startedOnMyDevice: false, meta: meta() },
      { session: forged, userCode, startedOnMyDevice: true, scopes: ['admin'], meta: meta() },
    ];

    for (const input of malformed)
      expect(await t.auth.deviceCode.approve(input as never)).toMatchObject({
        ok: false,
        code: 'session_expired',
      });

    expect(
      t.audit.events.filter((e) => e.userId === victim.userId && e.type === 'device_code.refused'),
    ).toEqual([]);

    // A live session's malformed approvals count like any other attempt.
    for (const input of malformed)
      expect(
        await t.auth.deviceCode.approve({ ...input, session: owner.session } as never),
      ).toMatchObject({ ok: false, code: 'forbidden' });

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false, code: 'rate_limited' });
  });

  it('needs fresh authentication', async () => {
    for (const credential of ['api-key', 'session'] as const) {
      const t = deviceApp({ credential });
      const owner = await t.user();

      t.clock.advance(10 * 60_000 + 1);

      const { userCode } = await t.start();

      expect(await t.approve(owner, userCode)).toMatchObject({
        ok: false,
        code: 'fresh_auth_required',
      });
    }
  });

  it('runs the beforeSensitiveAction hooks with the device action, or the key action for keys', async () => {
    for (const credential of ['api-key', 'session'] as const) {
      const actions: string[] = [];

      const t = deviceApp({
        credential,
        overrides: {
          hooks: {
            beforeSensitiveAction: [
              ({ action }) => {
                actions.push(action);
              },
            ],
          },
        },
      });

      const owner = await t.user();
      const { userCode } = await t.start();

      expect(await t.approve(owner, userCode)).toMatchObject({ ok: true });

      expect(actions).toEqual([
        credential === 'session' ? 'device_code_approve' : 'api_key_create',
      ]);
    }
  });

  type TwoFactorHelpers = {
    enrolled: (email: string) => Promise<{ session: never; secret: string }>;
    codeFor: (secret: string) => string;
    nextStep: () => void;
    auth: {
      twoFactor: {
        stepUp: (input: {
          session: never;
          proof: { kind: 'totp'; code: string };
          meta: ReturnType<typeof meta>;
        }) => Promise<{ ok: boolean }>;
      };
    };
  };

  it('asks the second factor of a user with one, and takes a code with the request', async () => {
    const t = deviceApp({ twoFactor: { stepUpWindow: '1m' } });
    const tf = t as unknown as TwoFactorHelpers;
    const enrolled = await tf.enrolled('tf@example.com');

    // Past the step-up the enrollment left in the session, still fresh.
    t.clock.advance(2 * 60_000);

    const { deviceCode: code, userCode } = await t.start();

    expect(await t.approve({ session: enrolled.session }, userCode)).toMatchObject({
      ok: false,
      code: 'second_factor_required',
    });

    expect(
      await t.approve({ session: enrolled.session }, userCode, {
        secondFactor: tf.codeFor(enrolled.secret),
      }),
    ).toMatchObject({ ok: true });

    expect(await t.poll(code)).toMatchObject({ ok: true, value: { kind: 'api-key' } });
  });

  it('issues the session through the second-factor enforcement, as a re-issue of the approving session', async () => {
    const t = deviceApp({ credential: 'session', twoFactor: { stepUpWindow: '1m' } });
    const tf = t as unknown as TwoFactorHelpers;
    const enrolled = await tf.enrolled('tf@example.com');

    t.clock.advance(2 * 60_000);

    // A code with the approval proves the factor for the approval, but the
    // session the enrollment ran in began before the factor existed and
    // holds no step-up, so the enforcement refuses the CLI's session.
    const coded = await t.start();

    expect(
      await t.approve({ session: enrolled.session }, coded.userCode, {
        secondFactor: tf.codeFor(enrolled.secret),
      }),
    ).toMatchObject({ ok: true });

    expect(await t.poll(coded.deviceCode)).toMatchObject({
      ok: false,
      error: 'access_denied',
      reason: 'second_factor_required:device-code',
    });

    // A step-up in the approving session lets it through.
    tf.nextStep();

    expect(
      await tf.auth.twoFactor.stepUp({
        session: enrolled.session,
        proof: { kind: 'totp', code: tf.codeFor(enrolled.secret) },
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    const stepped = await t.start();

    expect(await t.approve({ session: enrolled.session }, stepped.userCode)).toMatchObject({
      ok: true,
    });

    const polled = await t.poll(stepped.deviceCode);

    expect(polled).toMatchObject({ ok: true, value: { kind: 'session' } });

    if (!polled.ok || polled.value.kind !== 'session') throw new Error('no session');

    // The CLI's session is still inside the approver's fresh window, but the
    // step-up belonged to the approving session's id: it inherits none.
    const cli = await t.sessionOf(polled.value.token);

    if (!cli) throw new Error('no cli session');

    expect(t.auth.requireFreshAuth(cli)).toMatchObject({ ok: true });

    const another = await t.start({ deviceName: 'another-box' });

    expect(await t.approve({ session: cli }, another.userCode)).toMatchObject({
      ok: false,
      code: 'second_factor_required',
    });
  });

  it('refuses a user who owes a second factor', async () => {
    for (const credential of ['api-key', 'session'] as const) {
      const t = deviceApp({
        credential,
        overrides: {
          hooks: { sessionStanding: [() => ({ twoFactor: { state: 'enrollment-only' } })] },
        },
      });

      const owner = await t.user();
      const { userCode } = await t.start();

      expect(await t.approve(owner, userCode)).toMatchObject({
        ok: false,
        code: 'two_factor_enrollment_required',
      });
    }
  });

  it('refuses scopes the owner may not hold, at the approval', async () => {
    const t = deviceApp();
    const owner = await t.user('viewer');
    const { userCode } = await t.start({ scopes: ['repo:write'] });

    expect(await t.approve(owner, userCode)).toMatchObject({
      ok: false,
      reason: 'scope_not_permitted',
    });
  });

  it('throttles lookups and decisions per user and per address, right codes included', async () => {
    const t = deviceApp({
      plugin: {
        approvalsPerUser: { limit: 3, window: '15m' },
        approvalsPerIp: { limit: 4, window: '15m' },
      },
    });

    const owner = await t.user();
    const { userCode } = await t.start();

    const look = (session = owner.session, ip = BROWSER_IP) =>
      t.auth.deviceCode.lookup({ session, userCode, meta: meta(ip) });

    for (let i = 0; i < 3; i++) expect(await look()).toMatchObject({ ok: true });

    expect(await look()).toMatchObject({ ok: false, reason: 'rate_limited:device-approve-user' });

    const other = await t.user();

    expect(await look(other.session)).toMatchObject({ ok: true });
    expect(await look(other.session)).toMatchObject({ reason: 'rate_limited:device-approve-ip' });
    expect(await look(other.session, '203.0.113.99')).toMatchObject({ ok: true });
  });
});

describe('device code: secret rotation', () => {
  const OLD = 'test-secret-that-is-at-least-32-bytes-long';
  const NEW = 'a-brand-new-secret-at-least-32-bytes-long';

  it('approves a user code issued under the previous secret, and not without it', async () => {
    const t = deviceApp({ credential: 'session' });
    const { deviceCode: code, userCode } = await t.start();

    // Another app on the same token store: the secret rotated, the old one kept as previous.
    const rotated = deviceApp({
      credential: 'session',
      plugin: { store: t.store },
      overrides: { secret: NEW, previousSecret: OLD },
    });

    rotated.clock.set(t.clock.now());

    const dropped = deviceApp({
      credential: 'session',
      plugin: { store: t.store },
      overrides: { secret: NEW },
    });

    dropped.clock.set(t.clock.now());

    const stranger = await dropped.user();

    expect(await dropped.approve(stranger, userCode)).toMatchObject({ code: 'invalid_token' });

    const owner = await rotated.user();

    expect(await rotated.approve(owner, userCode)).toMatchObject({ ok: true });
    expect(await rotated.poll(code)).toMatchObject({ ok: true, value: { userId: owner.userId } });
  });
});

describe('device code: configuration', () => {
  const plugins = (options: DeviceCodeOptions, ahead: readonly object[] = []) =>
    createAuth({
      allowTestHelpers: true,
      stores: memoryStores(),
      password: { hasher: plainHasher(), breachCheck: false },
      secret: 'test-secret-that-is-at-least-32-bytes-long',
      mailer: { send: async () => undefined },
      urls: { resetPassword: (token: string) => `https://app.example/reset#${token}` },
      plugins: [...ahead, deviceCode(options)],
    } as unknown as Parameters<typeof createAuth>[0]);

  it('refuses a missing store, a bad uri, no clients and a bad client', () => {
    expect(() => deviceCode(base({ store: undefined as never }))).toThrow('store is required');

    expect(() => deviceCode(base({ verificationUri: 'http://app.example/device' }))).toThrow(
      'must be https',
    );

    expect(() => deviceCode(base({ verificationUri: 'not a url' }))).toThrow('absolute URL');

    expect(() => deviceCode(base({ verificationUri: 'https://app.example/device#x' }))).toThrow(
      'no credentials or fragment',
    );

    expect(deviceCode(base({ verificationUri: 'http://localhost:3000/device' })).id).toBe(
      'deviceCode',
    );

    expect(() => deviceCode(base({ clients: {} }))).toThrow('at least one client');
    expect(() => deviceCode(base({ clients: { 'Bad Id': { name: 'x' } } }))).toThrow('client id');
    expect(() => deviceCode(base({ clients: { cli: { name: '' } } }))).toThrow('needs a name');
  });

  it('caps the ttl at 15 minutes and keeps the interval in whole seconds from 1 to 60', () => {
    expect(() => deviceCode(base({ ttl: '16m' }))).toThrow('at most 15 minutes');
    expect(() => deviceCode(base({ ttl: 0 }))).toThrow('at most 15 minutes');
    expect(deviceCode(base({ ttl: '15m' })).id).toBe('deviceCode');
    expect(() => deviceCode(base({ interval: '500ms' }))).toThrow('whole seconds');
    expect(() => deviceCode(base({ interval: '61s' }))).toThrow('whole seconds');
    expect(() => deviceCode(base({ interval: '1500ms' }))).toThrow('whole seconds');
  });

  it('refuses scopes with the session credential, and a bad scope list', () => {
    expect(() => deviceCode(base({ scopes: ['repo:read'] }))).toThrow(
      'need the api-key credential',
    );

    const keys = apiKeys({
      store: new MemoryApiKeyStore(),
      prefix: 'acme',
      scopes: ['repo:read'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    });

    const withKeys = (scopes: unknown) =>
      deviceCode(
        base({
          credential: { kind: 'api-key', apiKeys: keys, expiresIn: '1d' },
          scopes: scopes as never,
        }),
      );

    expect(() => withKeys(['Repo'])).toThrow('must be 1 to 64');
    expect(() => withKeys(['a', 'a'])).toThrow('listed twice');
    expect(() => withKeys('a')).toThrow();
  });

  it('refuses a credential that is neither, and an api-key credential without the plugin or expiry', () => {
    expect(() => deviceCode(base({ credential: undefined as never }))).toThrow(
      'credential must be',
    );

    expect(() =>
      deviceCode(base({ credential: { kind: 'api-key', apiKeys: {}, expiresIn: '1d' } })),
    ).toThrow('must be the apiKeys(...) plugin');

    const keys = apiKeys({
      store: new MemoryApiKeyStore(),
      prefix: 'acme',
      scopes: ['repo:read'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    });

    expect(() =>
      deviceCode(
        base({ credential: { kind: 'api-key', apiKeys: keys, expiresIn: undefined as never } }),
      ),
    ).toThrow('expiresIn');
  });

  it('needs the apiKeys plugin listed first in the same createAuth', () => {
    const keys = () =>
      apiKeys({
        store: new MemoryApiKeyStore(),
        prefix: 'acme',
        scopes: ['repo:read'],
        permits: () => true,
        isActive: 'no-disabled-accounts',
      });

    const one = keys();
    const options = base({ credential: { kind: 'api-key', apiKeys: one, expiresIn: '1d' } });

    expect(() => plugins(options)).toThrow('list the apiKeys plugin');
    expect(() => plugins(options, [keys()])).toThrow('list the apiKeys plugin');
    expect(plugins(options, [one])).toHaveProperty('deviceCode');
  });

  it('refuses a token store without incrementAttemptsByHash, and a second start', () => {
    const store = new MemoryTokenStore();

    (store as { incrementAttemptsByHash?: unknown }).incrementAttemptsByHash = undefined;
    expect(() => plugins(base({ store }))).toThrow('incrementAttemptsByHash');

    const plugin = deviceCode(base());

    const config = {
      allowTestHelpers: true,
      stores: memoryStores(),
      password: { hasher: plainHasher(), breachCheck: false },
      secret: 'test-secret-that-is-at-least-32-bytes-long',
      mailer: { send: async () => undefined },
      urls: { resetPassword: (token: string) => `https://app.example/reset#${token}` },
      plugins: [plugin],
    } as unknown as Parameters<typeof createAuth>[0];

    createAuth(config);
    expect(() => createAuth(config)).toThrow('one plugin instance');
  });

  it('warns when a second factor guards password changes but not sensitive actions', () => {
    const t = deviceApp({
      credential: 'session',
      overrides: { hooks: { beforePasswordChange: [() => undefined] } },
    });

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        level: 'warn',
        message: expect.stringContaining('deviceCode:') as unknown,
      }),
    );
  });
});

describe('device code: after the mint', () => {
  it('leaves the CLI session alone when the approving session signs out after the poll', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const polled = await t.poll(code);

    if (!polled.ok || polled.value.kind !== 'session') throw new Error('no session');

    await t.auth.logout({ token: owner.token, meta: meta() });

    expect(await t.sessionOf(owner.token)).toBeNull();
    expect(await t.sessionOf(polled.value.token)).toMatchObject({ userId: owner.userId });
  });

  it('leaves the CLI key alone when the approving session signs out after the poll', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const polled = await t.poll(code);

    if (!polled.ok || polled.value.kind !== 'api-key') throw new Error('no key');

    await t.auth.logout({ token: owner.token, meta: meta() });

    expect(
      await t.auth.apiKeys.verify({
        headers: { authorization: `Bearer ${polled.value.token}` },
        meta: cliMeta(),
      }),
    ).toMatchObject({ ok: true, value: { user: { id: owner.userId } } });
  });
});

describe('device code: what is written down', () => {
  it.each(['api-key', 'session'] as const)(
    'puts no device code, user code or credential in an audit row or a log line (%s)',
    async (credential) => {
      const t = deviceApp({
        credential,
        plugin: { approvalsPerUser: { limit: 6, window: '15m' } },
      });

      const owner = await t.user();
      const secrets: string[] = [];

      const remember = (login: { deviceCode: string; userCode: string }) => {
        secrets.push(login.deviceCode, login.userCode, login.userCode.replaceAll('-', ''));
      };

      // A login approved and redeemed, with early polls on the way and a replay after.
      const first = await t.start();

      remember(first);
      await t.pollNow(first.deviceCode);
      await t.pollNow(first.deviceCode);
      await t.approve(owner, first.userCode);

      const polled = await t.poll(first.deviceCode, 10_000);

      if (!polled.ok) throw new Error(`no credential: ${polled.reason}`);

      secrets.push(polled.value.token);
      await t.poll(first.deviceCode, 10_000);

      // A login denied, approved again too late, then polled by the wrong client.
      const second = await t.start();

      remember(second);

      await t.auth.deviceCode.deny({
        session: owner.session,
        userCode: second.userCode,
        meta: meta(),
      });

      await t.approve(owner, second.userCode);
      await t.poll(second.deviceCode);
      await t.poll(second.deviceCode, 5_000, 'other-cli');

      // Wrong codes until the approval window is spent.
      for (let i = 0; i < 4; i++) await t.approve(owner, 'ABC-DEF-GHJ');

      expect(t.audit.events.map((e) => e.type)).toEqual(
        expect.arrayContaining([
          'device_code.started',
          'device_code.approved',
          'device_code.denied',
          'device_code.redeemed',
          'rate_limit.exceeded',
        ]),
      );

      const written = JSON.stringify([t.audit.events, t.lines]).toUpperCase();

      for (const secret of secrets) expect(written).not.toContain(secret.toUpperCase());
    },
  );
});
