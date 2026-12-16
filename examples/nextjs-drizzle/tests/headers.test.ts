// The pieces the pages rely on that need no server: the CSP, the GitHub
// redirect check and the fixed notices.
import { describe, expect, it } from 'vitest';
import { messageFor, noticeFor } from '../src/lib/messages';
import { githubAuthorizeUrl } from '../src/lib/redirect';
import { contentSecurityPolicy, formTargets, newNonce } from '../src/lib/security-headers';

describe('contentSecurityPolicy', () => {
  it('allows inline scripts only by nonce in production', () => {
    const policy = contentSecurityPolicy('abc', false);

    expect(policy).toContain("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(policy).not.toContain('unsafe-inline');
    expect(policy).not.toContain('unsafe-eval');
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("form-action 'self'");
  });

  it("adds 'unsafe-eval' and inline styles for the dev server only", () => {
    expect(contentSecurityPolicy('abc', true)).toContain("'unsafe-eval'");
    expect(contentSecurityPolicy('abc', true)).toContain("style-src 'self' 'unsafe-inline'");
  });

  it('lets a form send the browser on to GitHub only while GitHub sign-in is on', () => {
    expect(contentSecurityPolicy('abc', false, formTargets(false))).toContain(
      "form-action 'self';",
    );

    expect(contentSecurityPolicy('abc', false, formTargets(true))).toContain(
      "form-action 'self' https://github.com;",
    );
  });

  it('makes a different nonce each time', () => {
    expect(newNonce()).not.toBe(newNonce());
    expect(newNonce()).toMatch(/^[A-Za-z0-9+/]{22}==$/u);
  });
});

describe('githubAuthorizeUrl', () => {
  const standIn = 'http://localhost:3302';

  it("keeps the query of GitHub's authorize page", () => {
    expect(githubAuthorizeUrl('https://github.com/login/oauth/authorize?client_id=a&state=b')).toBe(
      'https://github.com/login/oauth/authorize?client_id=a&state=b',
    );
  });

  it('refuses any other page or host', () => {
    expect(() => githubAuthorizeUrl('https://evil.example/login/oauth/authorize?x=1')).toThrow();

    expect(() =>
      githubAuthorizeUrl('https://github.com.evil.example/login/oauth/authorize?x=1'),
    ).toThrow();

    expect(() => githubAuthorizeUrl('https://github.com/settings?x=1')).toThrow();
    expect(() => githubAuthorizeUrl('https://github.com/login/oauth/authorize/extra')).toThrow();
    expect(() => githubAuthorizeUrl('http://github.com/login/oauth/authorize')).toThrow();
  });

  it("accepts the stand-in's authorize page when one is set, and only then", () => {
    const url = `${standIn}/login/oauth/authorize?client_id=a&state=b`;

    expect(githubAuthorizeUrl(url, standIn)).toBe(url);
    expect(() => githubAuthorizeUrl(url)).toThrow();
  });

  it("refuses GitHub's page and other stand-in pages while a stand-in is set", () => {
    expect(() =>
      githubAuthorizeUrl('https://github.com/login/oauth/authorize?x=1', standIn),
    ).toThrow();

    expect(() => githubAuthorizeUrl(`${standIn}/settings?x=1`, standIn)).toThrow();

    expect(() =>
      githubAuthorizeUrl('http://localhost:3303/login/oauth/authorize', standIn),
    ).toThrow();
  });
});

describe('messages', () => {
  it('gives a known code its sentence and anything else the fallback', () => {
    expect(messageFor('invalid_credentials')).toBe(
      'That email and password do not match an account.',
    );

    expect(messageFor('<script>alert(1)</script>')).toBe(
      'Something went wrong. Try again in a moment.',
    );

    expect(messageFor('toString')).toBe('Something went wrong. Try again in a moment.');
  });

  it('shows only the fixed notices', () => {
    expect(noticeFor('signed-out')).toBe('You are signed out.');
    expect(noticeFor('You won a prize')).toBeUndefined();
    expect(noticeFor('constructor')).toBeUndefined();
    expect(noticeFor(undefined)).toBeUndefined();
  });
});
