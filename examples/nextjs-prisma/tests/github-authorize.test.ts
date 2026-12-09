import { describe, expect, it } from 'vitest';
import { githubAuthorizeQuery } from '../src/lib/github-authorize';

describe('githubAuthorizeQuery', () => {
  it("keeps the query of GitHub's authorize page", () => {
    expect(
      githubAuthorizeQuery('https://github.com/login/oauth/authorize?client_id=a&state=b'),
    ).toBe('?client_id=a&state=b');
  });

  it('refuses another host', () => {
    expect(() => githubAuthorizeQuery('https://evil.example/login/oauth/authorize?x=1')).toThrow();

    expect(() =>
      githubAuthorizeQuery('https://github.com.evil.example/login/oauth/authorize'),
    ).toThrow();

    expect(() => githubAuthorizeQuery('http://github.com/login/oauth/authorize?x=1')).toThrow();
  });

  it('refuses another page on GitHub', () => {
    expect(() => githubAuthorizeQuery('https://github.com/settings?x=1')).toThrow();
    expect(() => githubAuthorizeQuery('https://github.com/login/oauth/authorize/extra')).toThrow();
  });
});
