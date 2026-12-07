// The startup checks of createNextAuth, and the client IP through the trusted hops.
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it } from 'vitest';
import { createNextAuth, MAX_TRUSTED_HOPS, type NextAuthOptions } from '../src';
import { requestMeta, type RequestScope } from '../src/scope';
import { CSRF_SECRET, makeAuth, ORIGIN } from './support';

const { auth } = makeAuth();
const valid = { auth, trustedHops: 0, csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] } };

const boot = (overrides: Record<string, unknown>) =>
  createNextAuth({ ...valid, ...overrides } as unknown as NextAuthOptions);

describe('createNextAuth startup checks', () => {
  it('boots with valid options', () => {
    expect(boot({}).csrfFieldName).toBe('csrf_token');
    expect(boot({ csrf: { ...valid.csrf, fieldName: 'token' } }).csrfFieldName).toBe('token');
  });

  it('refuses a missing auth, a roles option that is not a function and a bad field name', () => {
    expect(() => boot({ auth: undefined })).toThrow(AuthConfigError);
    expect(() => boot({ auth: {} })).toThrow(AuthConfigError);
    expect(() => boot({ roles: ['admin'] })).toThrow(AuthConfigError);
    expect(() => boot({ csrf: { ...valid.csrf, fieldName: 'a b' } })).toThrow(AuthConfigError);
    expect(() => boot({ csrf: { ...valid.csrf, fieldName: 7 } })).toThrow(AuthConfigError);
  });

  it('refuses a hop count that is not a whole number from 0 to the cap', () => {
    for (const trustedHops of [-1, 1.5, MAX_TRUSTED_HOPS + 1, '1', ['10.0.0.1'], undefined])
      expect(() => boot({ trustedHops })).toThrow(AuthConfigError);

    expect(() => boot({ trustedHops: MAX_TRUSTED_HOPS })).not.toThrow();
  });

  it('refuses the CSRF settings the core refuses', () => {
    expect(() => boot({ csrf: { secrets: ['short'], allowedOrigins: [ORIGIN] } })).toThrow(
      AuthConfigError,
    );

    expect(() => boot({ csrf: { secrets: [CSRF_SECRET], allowedOrigins: [] } })).toThrow(
      AuthConfigError,
    );
  });

  it('refuses SameSite None on cookies that are not Secure, and takes a function as it is', () => {
    // A stand-in whose cookie config says None over a plain `session` cookie.
    const none = { ...auth, context: { ...auth.context, cookie: { sameSite: 'none' } } };

    expect(() => boot({ auth: none })).toThrow(AuthConfigError);

    const perOrigin = makeAuth({ secure: true, sameSite: () => 'lax' }).auth;

    expect(() => boot({ auth: perOrigin })).not.toThrow();
  });

  it('works with a stand-in auth that has no cookie config', () => {
    const { cookie: _cookie, ...context } = auth.context;

    expect(() => boot({ auth: { ...auth, context } })).not.toThrow();
  });
});

describe('the client IP', () => {
  const scope = (headers: Record<string, string>): RequestScope => ({
    method: 'GET',
    header: (name) => headers[name],
    cookieHeader: '',
    setCookie: () => undefined,
  });

  it('takes the entry Next.js wrote when no proxy is configured', () => {
    expect(requestMeta(scope({ 'x-forwarded-for': '198.51.100.7' }), 0).ip).toBe('198.51.100.7');
  });

  it('counts the proxies from the right of X-Forwarded-For', () => {
    const forwarded = { 'x-forwarded-for': '203.0.113.9, 198.51.100.7, 10.0.0.2' };

    expect(requestMeta(scope(forwarded), 1).ip).toBe('10.0.0.2');
    expect(requestMeta(scope(forwarded), 2).ip).toBe('198.51.100.7');
  });

  it('answers unknown with no header, and passes the user agent and origin', () => {
    expect(requestMeta(scope({}), 1)).toEqual({ ip: 'unknown', userAgent: '' });

    expect(requestMeta(scope({ 'user-agent': 'ua', origin: ORIGIN }), 1)).toEqual({
      ip: 'unknown',
      userAgent: 'ua',
      origin: ORIGIN,
    });
  });
});
