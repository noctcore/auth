import 'server-only';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { config } from '../../../node-server/config';
import { buildAuth } from '../../../oidc/auth';
import { readTrustedHops } from '../../lib/hops';

// lib/auth.ts with the OAuth plugin on: the auth from the Generic OIDC guide.
export const auth = buildAuth({
  async send(event) {
    process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
  },
});

export const nextAuth = createNextAuth({
  auth,
  trustedHops: readTrustedHops(process.env.TRUSTED_HOPS),
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
});

/** A redirect that sets cookies, for the Route Handlers below. */
export function redirectWith(location: string, cookies: readonly string[] = []): Response {
  const headers = new Headers({ location });

  for (const cookie of cookies) headers.append('set-cookie', cookie);

  return new Response(null, { status: 302, headers });
}
