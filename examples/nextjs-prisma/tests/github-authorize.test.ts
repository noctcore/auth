import { describe, expect, it } from 'vitest';
import { githubAuthorizeUrl } from '../src/lib/github-authorize';

const STAND_IN = 'http://localhost:3103';

describe('githubAuthorizeUrl', () => {
  it("keeps the query of GitHub's authorize page", () => {
    expect(githubAuthorizeUrl('https://github.com/login/oauth/authorize?client_id=a&state=b')).toBe(
      'https://github.com/login/oauth/authorize?client_id=a&state=b',
    );
  });

  it('refuses another host', () => {
    expect(() => githubAuthorizeUrl('https://evil.example/login/oauth/authorize?x=1')).toThrow();

    expect(() =>
      githubAuthorizeUrl('https://github.com.evil.example/login/oauth/authorize'),
    ).toThrow();

    expect(() => githubAuthorizeUrl('http://github.com/login/oauth/authorize?x=1')).toThrow();
  });

  it('refuses another page on GitHub', () => {
    expect(() => githubAuthorizeUrl('https://github.com/settings?x=1')).toThrow();
    expect(() => githubAuthorizeUrl('https://github.com/login/oauth/authorize/extra')).toThrow();
  });

  it("accepts the stand-in's authorize page when one is set, and only then", () => {
    const url = `${STAND_IN}/login/oauth/authorize?client_id=a&state=b`;

    expect(githubAuthorizeUrl(url, STAND_IN)).toBe(url);
    expect(() => githubAuthorizeUrl(url)).toThrow();
  });

  it("refuses GitHub's page and other stand-in pages while a stand-in is set", () => {
    expect(() =>
      githubAuthorizeUrl('https://github.com/login/oauth/authorize?x=1', STAND_IN),
    ).toThrow();

    expect(() => githubAuthorizeUrl(`${STAND_IN}/settings?x=1`, STAND_IN)).toThrow();

    expect(() =>
      githubAuthorizeUrl('http://localhost:3104/login/oauth/authorize', STAND_IN),
    ).toThrow();
  });
});
