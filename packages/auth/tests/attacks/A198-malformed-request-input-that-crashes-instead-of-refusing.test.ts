// A198: malformed request input that crashes a public function instead of
// being refused.
//
// A request is attacker text end to end: a `Cookie` header, a query string, an
// `Authorization` header, an `Origin`, a forwarded-for chain, a token or code
// in a link or a form. Sent malformed (a bad percent escape, a lone UTF-16
// surrogate, a null byte, non-ASCII bytes in `Authorization`, a header of a
// megabyte, the same header twice), a value that makes a parser or a store
// call throw turns into an unhandled error: a 500, a crashed worker or a
// stack trace in a log, and a cheap way to knock a door over.
//
// The memory stores take any string, a database store does not: PostgreSQL
// refuses a lone surrogate or a NUL inside JSON, and a NUL in any text, so
// such a value that reaches a write makes the store throw. A device name with
// a lone surrogate did exactly that: device start threw on PostgreSQL, from a
// request that needs no session.
//
// Stopped by: http/cookie.ts (`parseCookieHeader` skips a value whose escape
//   does not decode), http/csrf.ts and http/csrf-adapter.ts (an origin that
//   does not parse or a token that does not verify is a false verdict),
//   http/ip.ts (`clientIp` takes only an entry that is one address, else the
//   socket address), shared/email.ts (`normalizeEmail` answers null),
//   throttle/ip-key.ts (text that is not an address is keyed on its hash),
//   plugins/api-keys/verify.ts (a repeated or non-string `Authorization` is
//   malformed, a key looked for in the URL is decoded without throwing),
//   plugins/oauth/callback.ts (a repeated or non-string parameter counts as
//   missing), and shared/text.ts used where text reaches a store: a device
//   name (device-code/start.ts), an API key name and id (api-keys/create.ts,
//   api-keys/manage.ts), a provider id (oauth/linking.ts), an invitation
//   scope, payload and id (invitations/manage.ts) and a membership scope,
//   user id and role (membership/guards.ts) with a NUL or a lone surrogate
//   are refused before the store; a user agent (session-manager.ts,
//   device-code/start.ts) keeps either as U+FFFD; a cut to length
//   (`truncateText`) never splits a pair.
//
// The test is a fast-check property under the shared fixed seed
//   (`tests/property/runs.ts`), run against the in-memory stores, with every
//   store method watched for a NUL or a lone surrogate in its arguments: it
//   covers the functions and the input shapes listed below, not the framework
//   adapters. Device start also runs on the Prisma and Drizzle token stores
//   (`tests/device-code-text.int.test.ts` in each). Recovery codes go only to
//   a live challenge, in a fixed loop, not in the random runs: a wrong code at
//   a challenge that is already blocked never reaches the code check, and
//   many of them in one process skew V8's branch counts.
// Learn: Security defaults (/auth/security/)
import fc from 'fast-check';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  canonicalIp,
  clientIp,
  csrfOriginAllowed,
  csrfRequestAllowed,
  handOutCsrfToken,
  isSafeMethod,
  isTokenShape,
  isTrustedAddress,
  maskIp,
  normalizeEmail,
  parseCookieHeader,
  rateLimitIpKey,
  readCsrfCookies,
  resolveCsrfSettings,
  verifyCsrfToken,
  verifyDeviceToken,
  verifyFetchSite,
  verifyRequestOrigin,
  type RequestMeta,
} from '../../src';
import { apiKeyApp } from '../api-keys/setup';
import { CLIENT, deviceApp } from '../device-code/setup';
import { invitationApp } from '../invitations/setup';
import { membershipApp, SCOPE } from '../membership/setup';
import { oauthApp } from '../oauth/setup';
import { runs } from '../property/runs';
import { twoFactorApp } from '../two-factor/setup';
import { PASSWORD, setup } from './support';

const MEGABYTE = 1 << 20;

/** Values a client can send that no well-behaved one would. */
const FIXED = [
  '%',
  '%E0%A4%A',
  '%zz',
  '%C0%AF',
  '%ED%A0%80',
  '%00',
  '%FF%FE',
  '\uD800',
  'a\uDC00b',
  '\uDBFF\uDBFF',
  '%\uD800',
  'a\u0000b',
  '\u0000',
  'éÿ\u0080',
  '€\u{1F600}',
  '\r\n',
] as const;

/**
 * Header-sized values: a megabyte of one letter, of percent escapes and of
 * bare percent signs. Each goes through every function once, outside the
 * random runs, as hashing a megabyte hundreds of times would make the test slow.
 */
const MEGABYTE_VALUES = ['a'.repeat(MEGABYTE), '%41'.repeat(MEGABYTE / 3), '%'.repeat(MEGABYTE)];

const nasty = fc.oneof(
  fc.constantFrom(...FIXED),
  fc.string({ unit: 'binary', maxLength: 48 }),
  fc.string({
    unit: fc.constantFrom(
      '%',
      'E',
      '0',
      '\uD800',
      '\uDC00',
      '\u0000',
      'ÿ',
      ';',
      '=',
      ',',
      ' ',
      '.',
      'a',
    ),
    maxLength: 48,
  }),
);

/** The same header sent twice, as Node's `headersDistinct` and a record with two spellings hand it over. */
const twice = fc.tuple(nasty, nasty);

type Body = (value: string, pair: readonly [string, string]) => unknown;

/** Runs `body` over the generated values, then once over each megabyte value (as the value and as the first header). */
async function sweep(body: Body): Promise<void> {
  await fc.assert(
    fc.asyncProperty(nasty, twice, async (value, pair) => {
      await body(value, pair);
    }),
    runs(),
  );

  for (const big of MEGABYTE_VALUES) await body(big, [big, '%']);
}

/** A distinct client address for each run, so no per-address door fills up and hides the parser. */
let next = 0;

function freshMeta(userAgent: string, origin: string): RequestMeta {
  next++;

  return { ip: `10.${(next >> 16) & 255}.${(next >> 8) & 255}.${next & 255}`, userAgent, origin };
}

/**
 * A public error code, and an internal reason (a door's name after a colon
 * for a rate limit): fixed words, no input copied in.
 */
const CODE = /^[a-z_]{1,64}$/u;
const REASON = /^[a-z0-9_]{1,64}(?::[a-z0-9-]{1,64})?$/u;

/** Whether `value` is a string `pattern` matches. */
const shaped = (value: unknown, pattern: RegExp) =>
  typeof value === 'string' && pattern.test(value);

/** A typed refusal: an `AuthResult` failure with a code and a reason of the shapes above. */
function refused(result: unknown): void {
  const { ok, code, reason } = result as Record<string, unknown>;

  expect([ok, shaped(code, CODE), shaped(reason, REASON)]).toEqual([false, true, true]);
}

/** A device poll refusal: an RFC 8628 error code and an internal reason. */
function pollRefused(result: unknown): void {
  const { ok, error, reason } = result as Record<string, unknown>;

  expect(ok).toBe(false);
  expect(['authorization_pending', 'slow_down', 'access_denied', 'expired_token']).toContain(error);
  expect(shaped(reason, REASON)).toBe(true);
}

/** A result either way, never a throw: a success, or a typed refusal. */
function answered(result: unknown): void {
  if ((result as { ok?: unknown }).ok !== true) refused(result);
}

/** A NUL or a lone surrogate: PostgreSQL refuses either inside JSON, and a NUL in any text. */
// eslint-disable-next-line no-control-regex
const UNSTORABLE = /[\u0000\p{Cs}]/u;

/** Whether `value`, or any string inside it, holds a NUL or a lone surrogate. */
function holdsUnstorable(value: unknown, depth = 0): boolean {
  if (typeof value === 'string') return UNSTORABLE.test(value);
  if (depth > 6 || value === null || typeof value !== 'object' || ArrayBuffer.isView(value))
    return false;

  const inner: unknown[] = value instanceof Map ? [...value.entries()] : Object.values(value);

  return inner.some((item) => holdsUnstorable(item, depth + 1));
}

/** The stores an app was built on, as a list. */
const storesOf = (stores: object): unknown[] => Object.values(stores) as unknown[];

/**
 * Wraps every method of each store to record, as `Store.method`, a call that
 * carries a NUL or a lone surrogate: text a database store would throw on.
 * The memory stores take anything, so this is what stands in for one.
 */
function watchStores(stores: readonly unknown[]): string[] {
  const seen: string[] = [];

  for (const store of new Set(stores)) {
    if (store === null || typeof store !== 'object') continue;

    const target = store as Record<string, unknown>;
    const names = new Set<string>();

    for (
      let o: object | null = store;
      o !== null && o !== Object.prototype;
      o = Object.getPrototypeOf(o) as object | null
    )
      for (const name of Object.getOwnPropertyNames(o))
        if (name !== 'constructor' && typeof target[name] === 'function') names.add(name);

    for (const name of names) {
      const original = (target[name] as (...args: unknown[]) => unknown).bind(store);

      target[name] = (...args: unknown[]) => {
        if (holdsUnstorable(args)) seen.push(`${store.constructor.name}.${name}`);

        return original(...args);
      };
    }
  }

  return seen;
}

const HOPS = ['10.0.0.0/8'];
const SECRET = new Uint8Array(32).fill(7);

const csrf = resolveCsrfSettings(
  { secrets: ['x'.repeat(32)], allowedOrigins: ['https://app.example'] },
  true,
);

// Under coverage the megabyte values hash slowly (a second or two a test);
// without it the whole file runs in about a second.
describe('A198: malformed request input refuses, it does not crash', { timeout: 30_000 }, () => {
  it('the primitives that read a header or a cookie answer a refusal value', async () => {
    await sweep(async (value, [a, b]) => {
      const header = `__Host-session=${value}; ${value}=${value}; __Host-csrf=${a}; __Host-presession=${b}`;
      const cookies = parseCookieHeader(header);

      const csrfCookies = readCsrfCookies(csrf, header);

      expect(csrfCookies.token).toBe(cookies.get('__Host-csrf'));

      expect(csrfCookies.preSession).toBeNull();

      const request = { origin: value, secFetchSite: a };

      expect(
        verifyRequestOrigin({
          method: 'POST',
          origin: value,
          allowedOrigins: csrf.allowedOrigins,
        }),
      ).toBe(false);

      expect(verifyFetchSite({ method: value, secFetchSite: a, origin: b })).toBe(
        isSafeMethod(value),
      );

      expect(isSafeMethod(value)).toBe(
        /^(?:get|head|options)$/iu.test(value) && /^[A-Za-z]+$/u.test(value),
      );

      expect(csrfOriginAllowed(csrf, request)).toBe(false);

      expect(
        csrfRequestAllowed(csrf, {
          ...request,
          session: null,
          cookies: csrfCookies,
          headerToken: a,
        }),
      ).toBe(false);

      expect(
        verifyCsrfToken({ cookieToken: a, headerToken: a, binding: value, secrets: [SECRET] }),
      ).toBe(false);

      const handout = handOutCsrfToken(
        { secure: true, csrf },
        { session: null, cookies: csrfCookies, sameSite: 'lax' },
      );

      expect(handout.token).toMatch(/^[0-9a-f]{32}\.[0-9a-f]{64}$/u);

      expect(
        verifyDeviceToken(SECRET, value, { userId: 'u', epoch: 0, now: 0, maxAgeMs: 1 }),
      ).toBeNull();

      expect(isTokenShape(value)).toBe(false);
      expect(normalizeEmail(value)).toBeNull();
    });
  });

  it('the address readers never return text that is not an address', async () => {
    await sweep(async (value, pair) => {
      expect(canonicalIp(value)).toBeUndefined();
      expect(isTrustedAddress(value, HOPS)).toBe(false);
      expect(rateLimitIpKey(value)).toMatch(/^\?[0-9a-f]{64}$/u);

      expect(maskIp(value)).toEqual(
        value.includes(':') ? expect.stringMatching(/::$/u) : 'unknown',
      );

      for (const forwardedFor of [value, pair]) {
        for (const trustedHops of [HOPS, 1, 3] as const) {
          const ip = clientIp({
            remoteAddress: '10.0.0.1',
            forwardedFor,
            trustedHops,
            trustedHeader: forwardedFor,
          });

          expect(ip).toBe('10.0.0.1');
        }
      }
    });
  });

  describe('the core flows', () => {
    const t = setup();
    const seen = watchStores(storesOf(t.stores));
    let token = '';
    let session = {} as Awaited<ReturnType<typeof t.signedInUser>>['session'];

    beforeAll(async () => {
      ({ token, session } = await t.signedInUser());
    });

    it('answer a typed refusal for every malformed token, code, address and header', async () => {
      await sweep(async (value, [a, b]) => {
        const meta = freshMeta(a, b);
        const header = `${t.auth.cookieName}=${value}; ${t.auth.deviceCookieName}=${value}`;
        const read = t.auth.readSessionToken(header);
        const device = t.auth.readDeviceToken(header);

        expect(read).toBe(parseCookieHeader(header).get(t.auth.cookieName) ?? null);
        expect(device).toBe(parseCookieHeader(header).get(t.auth.deviceCookieName) ?? null);

        refused(await t.auth.validateRequest({ token: value, meta }));
        refused(await t.auth.validateRequest({ token: read, meta }));

        refused(
          await t.auth.login({
            email: value,
            password: value,
            deviceToken: device,
            captchaToken: value,
            meta,
          }),
        );

        refused(await t.auth.register({ email: value, password: value, meta }));
        refused(await t.auth.verifyPasswordResetCode({ email: value, code: value, meta }));
        refused(await t.auth.inspectPasswordReset({ token: value, meta }));

        refused(
          await t.auth.resetPassword({
            token: value,
            password: value,
            secondFactor: value,
            meta,
          }),
        );

        refused(await t.auth.verifyEmailLink({ token: value, session: null, meta }));
        refused(await t.auth.confirmEmailChangeLink({ token: value, session: null, meta }));
        refused(await t.auth.revertEmailChange({ token: value, meta }));

        refused(await t.auth.requestPasswordReset({ email: value, captchaToken: value, meta }));
        refused(await t.auth.resendEmailVerification({ email: value, captchaToken: value, meta }));
        expect(t.auth.normalizeEmail(value)).toBeNull();
        expect(await t.auth.isAddressHeld(value)).toBe(false);
        expect((await t.auth.logout({ token: value, meta })).cookie.value).toBe('');

        // Signed in, with the malformed value in each field a flow reads beside the session.
        answered(await t.auth.reauthenticate({ session, password: value, meta }));
        answered(await t.auth.verifyEmailCode({ session, code: value, meta }));
        answered(await t.auth.confirmEmailChangeCode({ session, code: value, meta }));
        answered(await t.auth.requestEmailChange({ session, newEmail: value, meta }));
        answered(await t.auth.sessions.revoke({ session, handle: value, meta }));

        answered(
          await t.auth.changePassword({ session, currentPassword: value, newPassword: a, meta }),
        );
      });

      // A login that succeeds keeps the user agent it was sent, in the session
      // row: one account per value, as every attempt counts toward a lock.
      for (const [i, value] of [...FIXED, ...MEGABYTE_VALUES].entries()) {
        const email = `agent${i}@example.com`;

        await t.signedInUser(email, freshMeta('vitest', '').ip);

        expect(
          await t.auth.login({ email, password: PASSWORD, meta: freshMeta(value, value) }),
        ).toMatchObject({ ok: true });
      }

      // The session the fuzzing ran beside is still live: nothing it sent ended it.
      expect(await t.sessionOf(token)).not.toBeNull();
      expect([...new Set(seen)]).toEqual([]);
    });
  });

  it('API keys: a malformed, non-ASCII or repeated Authorization header is refused', async () => {
    const app = apiKeyApp();
    const owner = await app.user();
    const key = await app.key(owner);
    const seen = watchStores([app.store, ...storesOf(app.stores)]);

    await sweep(async (value, [a, b]) => {
      const meta = freshMeta(a, b);

      const headerSets = [
        { authorization: `Bearer ${value}` },
        { authorization: value },
        { authorization: [`Bearer ${a}`, `Bearer ${b}`] },
        { authorization: [`Bearer ${key.token}`, `Bearer ${a}`] },
        { Authorization: `Bearer ${key.token}`, authorization: `Bearer ${a}` },
        { authorization: `Bearer ${a}`, cookie: value },
        { get: (name: string) => (name === 'authorization' ? `Bearer ${value}` : value) },
      ];

      for (const headers of headerSets) refused(await app.auth.apiKeys.verify({ headers, meta }));

      for (const url of [`/api?${value}`, `/${value}`, value])
        refused(
          await app.auth.apiKeys.verify({ headers: { authorization: `Bearer ${a}` }, url, meta }),
        );

      refused(await app.auth.apiKeys.createFromGrant({ grant: value, meta }));

      const create = {
        session: owner.session,
        name: value,
        scopes: [] as string[],
        expiresIn: '1d' as const,
        secondFactor: a,
        meta,
      };

      answered(await app.auth.apiKeys.create(create));
      answered(await app.auth.apiKeys.authorizeCreation(create));
      answered(await app.auth.apiKeys.create({ ...create, name: 'CI', scopes: [value] }));
      answered(await app.auth.apiKeys.revoke({ session: owner.session, id: value, meta }));

      expect(await app.auth.apiKeys.revokeLeaked({ token: value, meta })).toEqual({
        revoked: false,
      });
    });

    // The real key still works: every malformed request above was refused on its own.
    expect(await app.verify(key.token)).toMatchObject({ ok: true });
    expect([...new Set(seen)]).toEqual([]);
  });

  it('OAuth: a malformed or repeated query parameter or state cookie is refused', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser();
    const seen = watchStores([app.store, ...storesOf(app.stores)]);

    await sweep(async (value, [a, b]) => {
      const meta = freshMeta(a, b);
      const started = await app.start();
      const cookie = app.cookieHeader(started);
      const repeated = new URLSearchParams();

      repeated.append('state', started.state);
      repeated.append('state', a);
      repeated.append('code', b);

      const queries = [
        new URLSearchParams({ state: value, code: value }),
        new URLSearchParams({ state: started.state, code: value, iss: value }),
        new URLSearchParams({ state: started.state, error: value }),
        repeated,
        { state: [started.state, a], code: [b] },
        { state: value, code: value },
      ];

      for (const params of queries) {
        refused(
          await app.auth.oauth.callback({ provider: 'acme', params, cookieHeader: cookie, meta }),
        );

        refused(
          await app.auth.oauth.callback({
            provider: value,
            params,
            cookieHeader: `__Host-oauth-state=${value}`,
            meta,
          }),
        );
      }

      refused(await app.auth.oauth.authorize({ provider: value, returnTo: a, meta }));

      const fallback = await app.auth.oauth.authorize({
        provider: 'acme',
        returnTo: value,
        meta,
      });

      if (!fallback.ok) throw new Error(fallback.reason);

      refused(await app.auth.oauth.authorizeLink({ session: ada.session, provider: value, meta }));
      answered(await app.auth.oauth.unlink({ session: ada.session, provider: value, meta }));
      answered(await app.auth.oauth.providerTokens({ session: ada.session, provider: value }));
    });

    expect([...new Set(seen)]).toEqual([]);
  });

  it('device codes, invitations and second-factor challenges refuse a malformed code or token', async () => {
    // Room for every run in the approval windows: a limited answer skips the code.
    const devices = deviceApp({ plugin: { approvalsPerUser: { limit: 10_000, window: '15m' } } });
    const invites = invitationApp();
    const factors = twoFactorApp();
    const members = membershipApp();
    const approver = await devices.user();
    const inviter = await invites.user({ canInvite: true });
    const admin = await members.member('admin');
    const target = await members.member('member');
    const newcomer = await factors.signedIn('newcomer@example.com');
    const holder = await factors.enrolled('holder@example.com');

    const seen = watchStores(
      [devices, invites, factors, members].flatMap((app) => [app.store, ...storesOf(app.stores)]),
    );

    await sweep(async (value, [a, b]) => {
      const meta = freshMeta(a, b);

      pollRefused(
        await devices.auth.deviceCode.poll({ clientId: CLIENT, deviceCode: value, meta }),
      );

      pollRefused(await devices.auth.deviceCode.poll({ clientId: value, deviceCode: a, meta }));

      refused(
        await devices.auth.deviceCode.lookup({
          session: approver.session,
          userCode: value,
          meta,
        }),
      );

      refused(
        await devices.auth.deviceCode.approve({
          session: approver.session,
          userCode: value,
          startedOnMyDevice: true,
          meta,
        }),
      );

      refused(
        await devices.auth.deviceCode.deny({ session: approver.session, userCode: value, meta }),
      );

      refused(await devices.auth.deviceCode.start({ clientId: value, deviceName: b, meta }));
      // A real client: the name and the user agent are what reaches the stored login.
      answered(await devices.auth.deviceCode.start({ clientId: CLIENT, deviceName: value, meta }));
      refused(await invites.auth.invitations.accept({ session: null, token: value, meta }));
      refused(await invites.auth.invitations.register({ token: value, password: a, meta }));

      for (const [scope, email] of [
        [value, 'guest@example.com'],
        [SCOPE, value],
      ] as const)
        answered(
          await invites.auth.invitations.create({
            session: inviter.session,
            scope,
            email,
            payload: { role: a },
            meta,
          }),
        );

      const listed = { session: inviter.session, scope: value, meta };

      answered(await invites.auth.invitations.list(listed));
      answered(await invites.auth.invitations.revoke({ ...listed, id: a }));
      answered(await invites.auth.invitations.revoke({ ...listed, scope: SCOPE, id: value }));

      for (const [scope, userId, role] of [
        [value, target.userId, 'member'],
        [SCOPE, value, 'member'],
        [SCOPE, target.userId, value],
      ] as const) {
        const act = { session: admin.session, scope, userId, meta };

        answered(await members.auth.membership.add({ ...act, role }));
        answered(await members.auth.membership.changeRole({ ...act, role }));
        answered(await members.auth.membership.remove(act));
      }

      const cookie = `a=b; __Host-two-factor-device=${value}`;

      expect(factors.auth.twoFactor.readTrustedDeviceToken(cookie)).toBe(
        parseCookieHeader(cookie).get('__Host-two-factor-device') ?? null,
      );

      refused(await factors.auth.twoFactor.enroll({ challenge: value, meta }));

      answered(
        await factors.auth.twoFactor.confirmEnrollment({
          session: newcomer.session,
          code: value,
          meta,
        }),
      );

      answered(
        await factors.auth.twoFactor.challenge({ userId: holder.userId, rememberMe: true, meta }),
      );

      const totp = { kind: 'totp', code: value } as const;

      refused(await factors.auth.twoFactor.stepUp({ session: holder.session, proof: totp, meta }));

      refused(
        await factors.auth.twoFactor.verifyProof({
          userId: holder.userId,
          proof: totp,
          action: 'invite',
          meta,
        }),
      );

      for (const proof of [
        { kind: 'totp', code: value },
        { kind: 'trusted-device', token: value },
      ] as const)
        refused(await factors.auth.twoFactor.verifyChallenge({ challenge: value, proof, meta }));
    });

    // A live challenge from the same client, one account per value (a wrong
    // code counts against the account), so the malformed code itself is what
    // is refused.
    for (const [i, value] of [...FIXED, ...MEGABYTE_VALUES].entries()) {
      const email = `factor${i}@example.com`;

      factors.clock.advance(61_000);
      await factors.enrolled(email);

      const meta = freshMeta('vitest', 'https://app.example');
      const live = await factors.challenged(email, { ip: meta.ip });

      for (const proof of [
        { kind: 'recovery-code', code: value },
        { kind: 'totp', code: value },
        { kind: 'trusted-device', token: value },
      ] as const)
        refused(
          await factors.auth.twoFactor.verifyChallenge({ challenge: live.challenge, proof, meta }),
        );
    }

    expect([...new Set(seen)]).toEqual([]);
  });
});
