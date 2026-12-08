// A179: rotating addresses inside one IPv6 network, or respelling one address,
// to get a fresh per-IP budget on every request.
//
// A home line or a server gets a whole IPv6 /64, so its owner can send each
// request from a new address. Keyed on the address as written, every one of
// them, and every spelling of one address (`::1` and `0:0:0:0:0:0:0:1`,
// `::ffff:203.0.113.9` and `203.0.113.9`, upper case hex), got a budget of
// its own, which opened every door limited only per IP: register, the reset
// request, the OAuth callback window and the API key window.
//
// Stopped by: throttle/ip-key.ts (`rateLimitIpKey`: the canonical address, an
//   IPv6 address cut to its /64 or `throttle.ipv6Prefix`), used by every
//   per-IP key through `Throttle.ipKey`; tests/lint/per-ip-keys.test.ts fails
//   on a read of the request IP from a `meta` object (a member, a bracket or
//   a destructure) that does not go through it, though not on a read through
//   a renamed copy of `meta`. Audit rows, session records and the session
//   list keep the full address.
// Learn: Trust proxy and client IPs (/auth/learn/trust-proxy-and-client-ips/); core attacks A011, A105
import { describe, expect, it } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';
import { oauthApp } from '../oauth/setup';
import { meta, PASSWORD, setup } from './support';

/** Addresses inside 2001:db8:1:2::/64, each spelled differently. */
const NETWORK = [
  '2001:db8:1:2::1',
  '2001:db8:1:2:ffff:ffff:ffff:ffff',
  '2001:DB8:1:2:a:b:c:d',
  '2001:0db8:0001:0002:0000:0000:0000:0042',
  '2001:db8:1:2:1234::%eth0',
];

const ONE_DOOR = { limit: 3, window: '1m' } as const;

describe('A179: rotating addresses inside one IPv6 network', () => {
  it('refuses register after its limit, however the /64 is spent', async () => {
    const t = setup({ throttle: { doors: { register: ONE_DOOR } } });
    const answers = [];

    for (const [i, ip] of NETWORK.entries()) {
      answers.push(
        await t.auth.register({ email: `u${i}@example.com`, password: PASSWORD, meta: meta(ip) }),
      );
    }

    expect(answers.map((a) => a.ok || a.code)).toEqual([
      true,
      true,
      true,
      'rate_limited',
      'rate_limited',
    ]);

    // Another network is another caller.
    expect(
      await t.auth.register({
        email: 'other@example.com',
        password: PASSWORD,
        meta: meta('2001:db8:1:3::1'),
      }),
    ).toMatchObject({ ok: true });
  });

  it('refuses the reset request after its limit, however the /64 is spent', async () => {
    const t = setup({ throttle: { doors: { 'password-reset-request': ONE_DOOR } } });
    const answers = [];

    for (const ip of NETWORK) {
      answers.push(await t.auth.requestPasswordReset({ email: 'a@example.com', meta: meta(ip) }));
    }

    expect(answers.map((a) => a.ok || a.code)).toEqual([
      true,
      true,
      true,
      'rate_limited',
      'rate_limited',
    ]);
  });

  it('refuses the OAuth callback after its per-IP window, however the /64 is spent', async () => {
    const app = await oauthApp({ plugin: { perIp: ONE_DOOR } });
    const reasons = [];

    for (const ip of NETWORK) {
      const result = await app.auth.oauth.callback({
        provider: 'acme',
        params: {},
        cookieHeader: null,
        session: null,
        meta: meta(ip),
      });

      reasons.push(!result.ok && result.reason);
    }

    expect(reasons).toEqual([
      'state_cookie_missing',
      'state_cookie_missing',
      'state_cookie_missing',
      'rate_limited:oauth-callback-ip',
      'rate_limited:oauth-callback-ip',
    ]);
  });

  it('refuses API key guesses after the per-IP window, however the /64 is spent', async () => {
    const t = apiKeyApp({ plugin: { perIp: ONE_DOOR } });
    const { token } = await t.key(await t.user());
    const reasons = [];

    for (const [i, ip] of NETWORK.entries()) {
      const guess = `acme_${'a'.repeat(12)}_${i.toString(16).padStart(64, '0')}`;
      const result = await t.verify(guess, ip);

      reasons.push(!result.ok && result.reason);
    }

    expect(reasons.slice(3)).toEqual(['rate_limited:api-key-ip', 'rate_limited:api-key-ip']);

    // The right key from the same network is refused too: the window is the network's.
    expect(await t.verify(token, '2001:db8:1:2::77')).toMatchObject({
      reason: 'rate_limited:api-key-ip',
    });

    expect(await t.verify(token, '2001:db8:1:3::77')).toMatchObject({ ok: true });
  });
});

describe('A179: respelling one address', () => {
  it.each([
    ['loopback', ['::1', '0:0:0:0:0:0:0:1', '0000:0000:0000:0000:0000:0000:0000:0001', '::1']],
    [
      'IPv4 and its mapped form',
      ['203.0.113.9', '::ffff:203.0.113.9', '::FFFF:203.0.113.9', '0:0:0:0:0:ffff:cb00:7109'],
    ],
  ])('counts every spelling of %s as one client', async (_, spellings) => {
    const t = setup({ throttle: { doors: { register: ONE_DOOR } } });
    const answers = [];

    for (const [i, ip] of spellings.entries()) {
      answers.push(
        await t.auth.register({ email: `s${i}@example.com`, password: PASSWORD, meta: meta(ip) }),
      );
    }

    expect(answers.map((a) => a.ok || a.code)).toEqual([true, true, true, 'rate_limited']);
  });

  it('keeps the full address in the audit row, the session record and the session list', async () => {
    const t = setup();
    const ip = '2001:DB8:1:2:a:b:c:d';
    const { session } = await t.signedInUser('kept@example.com', ip);

    expect(t.audit.events.map((e) => e.meta?.ip)).toContain(ip);
    expect((await t.stores.sessions.listByUser(session.userId)).map((s) => s.ip)).toEqual([ip]);
    expect((await t.auth.sessions.list(session)).map((s) => s.ip)).toEqual([ip]);
  });
});
