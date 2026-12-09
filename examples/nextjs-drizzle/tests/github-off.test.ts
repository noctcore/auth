// GitHub sign-in stays off, and its routes answer 404, until both GitHub
// credentials are set. No database needed: the pool connects on the first
// query, and these requests never get that far.
import { beforeAll, describe, expect, it, vi } from 'vitest';

describe('GitHub sign-in without credentials', () => {
  beforeAll(() => {
    vi.stubEnv('AUTH_SECRET', 'unit-auth-secret-that-is-at-least-32-bytes');
    vi.stubEnv('CSRF_SECRET', 'unit-csrf-secret-that-is-at-least-32-bytes');
    vi.stubEnv('GITHUB_CLIENT_ID', '');
    vi.stubEnv('GITHUB_CLIENT_SECRET', '');
  });

  it('has no OAuth flows', async () => {
    const { oauthFlows } = await import('@noctcore/auth/oauth');
    const { auth } = await import('../src/lib/auth');

    expect(oauthFlows(auth)).toBeNull();
  });

  it('answers 404 on the start and callback routes', async () => {
    const start = await import('../src/app/auth/oauth/[provider]/route');
    const callback = await import('../src/app/auth/oauth/[provider]/callback/route');
    const segment = { params: Promise.resolve({ provider: 'github' }) };

    for (const route of [start, callback]) {
      const response = await route.GET(
        new Request('http://localhost:3300/auth/oauth/github', {
          headers: { 'user-agent': 'vitest' },
        }),
        segment,
      );

      expect(response.status).toBe(404);
    }
  });
});
