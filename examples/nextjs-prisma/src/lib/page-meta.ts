import { clientIp, type RequestMeta } from '@noctcore/auth';
import { headers } from 'next/headers';
import { config } from './auth';

/**
 * The request meta for a Server Component, which gets no `meta` from the
 * adapter: a read such as `apiKeys.list` audits a refusal with it. The same
 * rule the adapter uses for actions: Next.js wrote the rightmost
 * X-Forwarded-For entry when no proxy did, so it counts as one hop.
 */
export async function pageMeta(): Promise<RequestMeta> {
  const request = await headers();

  return {
    ip:
      clientIp({
        remoteAddress: undefined,
        forwardedFor: request.get('x-forwarded-for'),
        trustedHops: Math.max(config.trustedHops, 1),
      }) ?? 'unknown',
    userAgent: request.get('user-agent') ?? '',
  };
}
