// The device-code paths a normal flow seldom reaches: a decision lost to a
// racing caller, a store answering what a racing poll left, a user or session
// no frozen view can be made of, a client removed from the config while its
// login was live, and the config and helper refusals.
import { describe, expect, it, vi } from 'vitest';
import { cryptoRandom } from '../../src/crypto/random';
import { grantFlowsOf } from '../../src/plugins/api-keys/grants';
import { deviceCode, type DeviceCodeOptions } from '../../src/plugins/device-code';
import { DECISION_PURPOSE, USER_CODE_ROW_PURPOSE } from '../../src/ports/device-logins';
import { MemoryTokenStore, manualClock } from '../../src/testing';
import { OneTimeTokens } from '../../src/tokens/one-time-tokens';
import { CLIENT, cliMeta, deviceApp, meta, VERIFY } from './setup';

const deep = () => {
  let value: Record<string, unknown> = {};

  for (let i = 0; i < 80; i++) value = { inner: value };

  return value;
};

// Each start draws its device code, then its user codes, 32 bytes each: the
// second draw is the first start's user code. Draws forced to 7 all give the
// same user code.
const forced = (taken: readonly number[]) => {
  let draws = 0;

  return (bytes: Uint8Array) => {
    if (bytes.length === 32) draws++;

    if (taken.includes(draws)) bytes.fill(7);
    else cryptoRandom(bytes);
  };
};

describe('device code: decisions that lose a race', () => {
  it('answers invalid_token to a deny when another decision took the user code first', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { userCode } = await t.start();
    const consume = t.store.consume.bind(t.store);

    vi.spyOn(t.store, 'consume').mockImplementationOnce(async (purpose, hash) =>
      purpose === USER_CODE_ROW_PURPOSE ? null : consume(purpose, hash),
    );

    expect(
      await t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(t.audit.events.some((e) => e.type === 'device_code.denied')).toBe(false);
  });

  it('answers expired_token to a poll whose decision a racing poll took', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const consume = t.store.consume.bind(t.store);

    vi.spyOn(t.store, 'consume').mockImplementation(async (purpose, hash) =>
      purpose === DECISION_PURPOSE ? null : consume(purpose, hash),
    );

    expect(await t.poll(code)).toMatchObject({ error: 'expired_token' });
  });

  it('mints nothing from an approved decision that names no key grant', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const consume = t.store.consume.bind(t.store);

    vi.spyOn(t.store, 'consume').mockImplementation(async (purpose, hash) => {
      const row = await consume(purpose, hash);

      if (purpose !== DECISION_PURPOSE || !row) return row;

      const { key: _key, ...data } = row.data;

      return { ...row, data };
    });

    expect(await t.poll(code)).toMatchObject({ error: 'access_denied' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'device_code.refused',
      reason: 'grant_missing',
    });
  });
});

describe('device code: owners and sessions no view can be made of', () => {
  it('refuses an approval when the owner is gone or cannot be frozen, or the session cannot', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { userCode } = await t.start();
    const user = await t.auth.context.users.findById(owner.userId);
    const findUser = vi.spyOn(t.auth.context.users, 'findById');

    findUser.mockResolvedValueOnce(null);

    expect(await t.approve(owner, userCode)).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'owner_missing',
    });

    findUser.mockResolvedValueOnce({ ...user, extra: deep() } as never);

    expect(await t.approve(owner, userCode)).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'user_too_deep',
    });

    const get = t.stores.sessions.get.bind(t.stores.sessions);

    vi.spyOn(t.stores.sessions, 'get').mockImplementation(async (id) => {
      const stored = await get(id);

      return stored && { ...stored, attributes: deep() as never };
    });

    expect(await t.approve(owner, userCode)).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'session_too_deep',
    });
  });

  it('answers access_denied at the poll when the owner cannot be frozen', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user();
    const { deviceCode: code, userCode } = await t.start();

    await t.approve(owner, userCode);

    const user = await t.auth.context.users.findById(owner.userId);

    vi.spyOn(t.auth.context.users, 'findById').mockResolvedValueOnce({
      ...user,
      extra: deep(),
    } as never);

    expect(await t.poll(code)).toMatchObject({ error: 'access_denied' });
    expect(t.audit.events.at(-1)).toMatchObject({ reason: 'user_too_deep' });
  });
});

describe('device code: second-factor standing', () => {
  it('refuses a user in the enrollment grace, and approves one whose standing owes nothing', async () => {
    const grace = deviceApp({
      credential: 'session',
      overrides: {
        hooks: {
          sessionStanding: [
            () => ({ twoFactor: { state: 'grace', graceEndsAt: Date.UTC(2026, 1, 1) } }),
          ],
        },
      },
    });

    const late = await grace.user();
    const pending = await grace.start();

    expect(await grace.approve(late, pending.userCode)).toMatchObject({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_pending',
    });

    const clear = deviceApp({
      credential: 'session',
      overrides: { hooks: { sessionStanding: [() => undefined] } },
    });

    const owner = await clear.user();
    const started = await clear.start();

    expect(await clear.approve(owner, started.userCode)).toMatchObject({ ok: true });
  });
});

describe('device code: a client removed while its login was live', () => {
  it('can still be denied, the screen showing the client id, and never pays out', async () => {
    const store = new MemoryTokenStore();
    const before = deviceApp({ plugin: { store } });
    const started = await before.start({ clientId: 'other-cli' });

    // The app restarts with the client gone from its config, on the same store.
    const after = deviceApp({
      plugin: { store, clients: { [CLIENT]: { name: 'Acme CLI' } } },
    });

    const owner = await after.user();

    expect(
      await after.auth.deviceCode.deny({
        session: owner.session,
        userCode: started.userCode,
        meta: meta(),
      }),
    ).toMatchObject({
      ok: true,
      value: { login: { client: { id: 'other-cli', name: 'other-cli' } } },
    });

    const polled = await after.auth.deviceCode.poll({
      clientId: 'other-cli',
      deviceCode: started.deviceCode,
      meta: cliMeta(),
    });

    // A client the app no longer lists can never poll, so nothing is minted.
    expect(polled).toMatchObject({ error: 'expired_token' });

    for (const t of [before, after])
      expect(t.audit.events.some((e) => e.type.startsWith('api_key.'))).toBe(false);

    expect(await after.keyStore.listByUser(owner.userId)).toEqual([]);
  });
});

describe('device code: start edges', () => {
  it('refuses a device name with a control character, and keeps an empty user agent', async () => {
    const t = deviceApp();

    expect(
      await t.auth.deviceCode.start({
        clientId: CLIENT,
        deviceName: 'build\u0007box',
        scopes: [],
        meta: cliMeta(),
      }),
    ).toMatchObject({ ok: false, reason: 'invalid_device_name' });

    const owner = await t.user();

    const started = await t.auth.deviceCode.start({
      clientId: CLIENT,
      deviceName: 'build-box',
      scopes: [],
      meta: { ip: '198.51.100.21' },
    });

    if (!started.ok) throw new Error(started.reason);

    expect(
      await t.auth.deviceCode.lookup({
        session: owner.session,
        userCode: started.value.userCode,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true, value: { startedFrom: { userAgent: '' } } });
  });

  it('shows no location without a locate function', async () => {
    const t = deviceApp({ plugin: { locate: undefined as never } });
    const owner = await t.user();
    const { userCode } = await t.start();

    expect(
      await t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: true, value: { startedFrom: { location: null } } });
  });

  it('draws again when a user code is already claimed, and gives up after three in a row', async () => {
    const once = deviceApp({ overrides: { random: forced([2, 4]) } });
    const first = await once.start();
    const second = await once.start({ deviceName: 'other-box' });

    expect(second.userCode).not.toBe(first.userCode);

    const owner = await once.user();

    expect(await once.approve(owner, second.userCode)).toMatchObject({ ok: true });

    const thrice = deviceApp({ overrides: { random: forced([2, 4, 5, 6]) } });

    await thrice.start();

    await expect(thrice.start({ deviceName: 'other-box' })).rejects.toThrow(
      'three user codes in a row were taken',
    );
  });

  it('draws again when the code is live on a store another instance shares, its claim unseen', async () => {
    // Two instances on one token store, each with its own throttle store:
    // the second's claim passes, and opening finds the first's live row.
    const store = new MemoryTokenStore();

    const one = deviceApp({
      credential: 'session',
      plugin: { store },
      overrides: { random: forced([2]) },
    });

    const two = deviceApp({
      credential: 'session',
      plugin: { store },
      overrides: { random: forced([2]) },
    });

    const first = await one.start();
    const second = await two.start({ deviceName: 'other-box' });

    expect(second.userCode).not.toBe(first.userCode);

    const owner = await one.user();

    expect(await one.approve(owner, first.userCode)).toMatchObject({
      ok: true,
      value: { login: { deviceName: 'build-box' } },
    });
  });

  it('takes a start that leaves out the scopes as asking for none', async () => {
    const t = deviceApp({ credential: 'session' });

    const started = await t.auth.deviceCode.start({
      clientId: CLIENT,
      deviceName: 'build-box',
      meta: cliMeta(),
    });

    expect(started).toMatchObject({ ok: true });
  });
});

describe('device code: configuration edges', () => {
  const base = (overrides: Partial<DeviceCodeOptions> = {}): DeviceCodeOptions => ({
    store: new MemoryTokenStore(),
    verificationUri: VERIFY,
    clients: { [CLIENT]: { name: 'Acme CLI' } },
    credential: { kind: 'session' },
    ...overrides,
  });

  it('refuses clients that are no map, and a throttle rule without a positive limit or window', () => {
    for (const clients of [[], null, 'acme-cli'])
      expect(() => deviceCode(base({ clients: clients as never }))).toThrow(
        'clients must map client ids',
      );

    expect(() => deviceCode(base({ approvalsPerUser: { limit: 0, window: '15m' } }))).toThrow(
      'approvalsPerUser.limit must be a positive integer',
    );

    expect(() => deviceCode(base({ approvalsPerIp: { limit: 1.5, window: '15m' } }))).toThrow(
      'approvalsPerIp.limit must be a positive integer',
    );

    expect(() => deviceCode(base({ startsPerIp: { limit: 5, window: 0 } }))).toThrow(
      'startsPerIp.window must be positive',
    );
  });
});

describe('device code: helpers it builds on', () => {
  it('finds no grant flows on anything but a started API keys plugin', () => {
    for (const value of [null, undefined, 'apiKeys', 42, {}, { flows: () => null }])
      expect(grantFlowsOf(value)).toBeNull();
  });

  it('issues a link only to a SHA-256 hash in hex', async () => {
    const clock = manualClock(Date.UTC(2026, 0, 1));

    const tokens = new OneTimeTokens(
      new MemoryTokenStore(),
      clock,
      cryptoRandom,
      new TextEncoder().encode('server-secret-server-secret-0000'),
    );

    await expect(tokens.issueLinkToHash('device', 'u1', 60_000, 'not-a-hash')).rejects.toThrow(
      'the hash must be a SHA-256 in hex',
    );
  });
});
