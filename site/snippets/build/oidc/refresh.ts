import { toPublicError, type StoredSession } from '@noctcore/auth';
import type { AppAuth } from './auth';

type Session = StoredSession<Record<string, never>>;

/**
 * GET /account/acme/profile: the signed-in user's profile at the provider,
 * read with an access token that is still good. The plugin must keep tokens
 * (`tokens: { cipher }`); without them this call throws `AuthConfigError`.
 */
export async function providerProfile(auth: AppAuth, session: Session) {
  const token = await auth.oauth.refreshProviderTokens({ session, provider: 'acme' });

  if (!token.ok) {
    // The grant is gone. The link stays: send the user through the provider
    // again (`authorize`), and that sign-in stores new tokens.
    if (token.code === 'oauth_reconnect_required')
      return { status: 409, body: { error: toPublicError(token), reconnect: '/auth/acme' } };

    // `session_expired`, `forbidden` (not linked), or `oauth_failed`: the
    // provider did not answer, the kept tokens stay, try again later.
    const status = token.code === 'session_expired' ? 401 : token.code === 'forbidden' ? 403 : 502;

    return { status, body: { error: toPublicError(token) } };
  }

  const response = await fetch('https://api.acme.example/me', {
    headers: { authorization: `Bearer ${token.value.accessToken}` },
  });

  return { status: response.status, body: (await response.json()) as unknown };
}
