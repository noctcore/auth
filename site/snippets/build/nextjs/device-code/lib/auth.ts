import 'server-only';
import { clientIp, type RequestMeta } from '@noctcore/auth';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { buildAuth } from '../../../device-code/auth';
import { config } from '../../../node-server/config';
import { readTrustedHops } from '../../lib/hops';

// lib/auth.ts with the device-code plugin on: the auth from the Device-code guide.
export const auth = buildAuth({
  async send(event) {
    process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
  },
});

const trustedHops = readTrustedHops(process.env.TRUSTED_HOPS);

export const nextAuth = createNextAuth({
  auth,
  trustedHops,
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
});

/**
 * The request metadata for the CLI's two routes, which are not wrapped (see
 * their files). Next.js writes the peer address into X-Forwarded-For when no
 * proxy did, so it counts as one hop, as in the adapter.
 */
export function cliMeta(request: Request): RequestMeta {
  return {
    ip:
      clientIp({
        remoteAddress: undefined,
        forwardedFor: request.headers.get('x-forwarded-for') ?? undefined,
        trustedHops: Math.max(trustedHops, 1),
      }) ?? 'unknown',
    userAgent: request.headers.get('user-agent') ?? '',
  };
}
