import { describe, expect, it } from 'vitest';
import { appOrigin } from '../scripts/app-origin';

describe('appOrigin', () => {
  it('defaults to the kit on localhost', () => {
    expect(appOrigin(undefined)).toBe('http://localhost:3100');
  });

  it('allows plain http on this machine only', () => {
    expect(appOrigin('http://localhost:3100')).toBe('http://localhost:3100');
    expect(appOrigin('http://127.0.0.1:3100/')).toBe('http://127.0.0.1:3100');
    expect(appOrigin('http://[::1]:3100')).toBe('http://[::1]:3100');
  });

  it('allows https anywhere', () => {
    expect(appOrigin('https://app.example.com/some/path')).toBe('https://app.example.com');
  });

  it('refuses plain http to another host, so the key never travels in cleartext', () => {
    expect(() => appOrigin('http://app.example.com')).toThrow(/cleartext/u);
    expect(() => appOrigin('http://localhost.example.com')).toThrow(/cleartext/u);
    expect(() => appOrigin('http://10.0.0.5:3100')).toThrow(/cleartext/u);
  });

  it('refuses a scheme that is not http or https', () => {
    expect(() => appOrigin('ftp://localhost')).toThrow(/cleartext/u);
  });
});
