// A195: malformed request input that crashes a public function instead of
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
// Stopped by: http/cookie.ts (`parseCookieHeader` skips a value whose escape
//   does not decode), http/csrf.ts and http/csrf-adapter.ts (an origin that
//   does not parse or a token that does not verify is a false verdict),
//   http/ip.ts (`clientIp` takes only an entry that is one address, else the
//   socket address), shared/email.ts (`normalizeEmail` answers null),
//   throttle/ip-key.ts (text that is not an address is keyed on its hash),
//   plugins/api-keys/verify.ts (a repeated or non-string `Authorization` is
//   malformed, a key looked for in the URL is decoded without throwing),
//   plugins/oauth/callback.ts (a repeated or non-string parameter counts as
//   missing). The test is a fast-check property under the shared fixed seed
//   (`tests/property/runs.ts`), run against the in-memory stores: it covers
//   the functions and the input shapes listed below, not a database store's
//   own handling of the same text, and not the framework adapters.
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
import { oauthApp } from '../oauth/setup';
import { runs } from '../property/runs';
import { twoFactorApp } from '../two-factor/setup';
import { setup } from './support';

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
  'a'.repeat(MEGABYTE),
  '%41'.repeat(MEGABYTE / 3),
  '%'.repeat(MEGABYTE),
] as const;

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

/** A distinct client address for each run, so no per-address door fills up and hides the parser. */
let next = 0;
function freshMeta(userAgent: string, origin: string): RequestMeta {
  next++;

  return { ip: `10.${(next >> 16) & 255}.${(next >> 8) & 255}.${next & 255}`, userAgent, origin };
}

/** A typed refusal: an `AuthResult` failure with a string code and reason. */
function refused(result: unknown): void {
  expect(result).toMatchObject({ ok: false });
  expect(typeof (result as { code: unknown }).code).toBe('string');
  expect(typeof (result as { reason: unknown }).reason).toBe('string');
}

/** A device poll refusal: an RFC 8628 error code and an internal reason. */
function pollRefused(result: unknown): void {
  expect(result).toMatchObject({ ok: false });
  expect(['authorization_pending', 'slow_down', 'access_denied', 'expired_token']).toContain(
    (result as { error: unknown }).error,
  );
  expect(typeof (result as { reason: unknown }).reason).toBe('string');
}

const HOPS = ['10.0.0.0/8'];
const SECRET = new Uint8Array(32).fill(7);
const csrf = resolveCsrfSettings(
  { secrets: ['x'.repeat(32)], allowedOrigins: ['https://app.example'] },
  true,
);

describe('A195: malformed request input refuses, it does not crash', () => {
  it('the primitives that read a header or a cookie answer a refusal value', () => {
    fc.assert(
      fc.property(nasty, twice, (value, [a, b]) => {
        const header = `__Host-session=${value}; ${value}=${value}; __Host-csrf=${a}; __Host-presession=${b}`;
        const cookies = parseCookieHeader(header);

        for (const read of cookies.values()) expect(typeof read).toBe('string');

        const csrfCookies = readCsrfCookies(csrf, header);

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
      }),
      runs(),
    );
  });

  it('the address readers never return text that is not an address', () => {
    fc.assert(
      fc.property(nasty, twice, (value, pair) => {
        expect(canonicalIp(value)).toBeUndefined();
        expect(isTrustedAddress(value, HOPS)).toBe(false);
        expect(rateLimitIpKey(value)).toMatch(/^\?[0-9a-f]{64}$/u);
        expect(typeof maskIp(value)).toBe('string');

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
      }),
      runs(),
    );
  });

  describe('the core flows', () => {
    const t = setup();
    let token = '';

    beforeAll(async () => {
      ({ token } = await t.signedInUser());
    });

    it('answer a typed refusal for every malformed token, code, address and header', async () => {
      await fc.assert(
        fc.asyncProperty(nasty, twice, async (value, [a, b]) => {
          const meta = freshMeta(a, b);
          const header = `${t.auth.cookieName}=${value}; ${t.auth.deviceCookieName}=${value}`;
          const read = t.auth.readSessionToken(header);
          const device = t.auth.readDeviceToken(header);

          expect([null, 'string']).toContain(read === null ? null : typeof read);
          expect([null, 'string']).toContain(device === null ? null : typeof device);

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
          expect(t.auth.normalizeEmail(value)).toBeNull();
          expect(await t.auth.isAddressHeld(value)).toBe(false);
          expect((await t.auth.logout({ token: value, meta })).cookie.value).toBe('');
        }),
        runs(),
      );

      // The session the fuzzing ran beside is still live: nothing it sent ended it.
      expect(await t.sessionOf(token)).not.toBeNull();
    });
  });

  it('API keys: a malformed, non-ASCII or repeated Authorization header is refused', async () => {
    const app = apiKeyApp();
    const owner = await app.user();
    const key = await app.key(owner);

    await fc.assert(
      fc.asyncProperty(nasty, twice, async (value, [a, b]) => {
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
      }),
      runs(),
    );

    // The real key still works: every malformed request above was refused on its own.
    expect(await app.verify(key.token)).toMatchObject({ ok: true });
  });

  it('OAuth: a malformed or repeated query parameter or state cookie is refused', async () => {
    const app = await oauthApp();

    await fc.assert(
      fc.asyncProperty(nasty, twice, async (value, [a, b]) => {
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
      }),
      runs(),
    );
  });

  it('device codes, invitations and second-factor challenges refuse a malformed code or token', async () => {
    const devices = deviceApp();
    const invites = invitationApp();
    const factors = twoFactorApp();
    const approver = await devices.user();

    await fc.assert(
      fc.asyncProperty(nasty, twice, async (value, [a, b]) => {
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
        refused(await invites.auth.invitations.accept({ session: null, token: value, meta }));
        refused(await invites.auth.invitations.register({ token: value, password: a, meta }));

        for (const proof of [
          { kind: 'totp', code: value },
          { kind: 'recovery-code', code: value },
          { kind: 'trusted-device', token: value },
        ] as const)
          refused(await factors.auth.twoFactor.verifyChallenge({ challenge: value, proof, meta }));
      }),
      runs(),
    );
  });
});
