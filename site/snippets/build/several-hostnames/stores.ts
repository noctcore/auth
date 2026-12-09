import { redisStores } from '@noctcore/auth-redis';
import type { Redis } from 'ioredis';

/**
 * One set of stores for every host. Sessions, the revocation epoch, lockout counters and
 * tokens live under one key prefix, so a password reset on one host ends the user's sessions
 * on the others, and a lockout budget is spent once, not once per host. The host-only cookie
 * is what keeps a browser's session on the host that set it.
 */
export function sharedRedisStores(redis: Redis) {
  return redisStores(redis, { prefix: 'auth:' });
}
