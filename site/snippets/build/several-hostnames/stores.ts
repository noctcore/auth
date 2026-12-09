import { redisStores } from '@noctcore/auth-redis';
import type { Redis } from 'ioredis';

/**
 * The sessions and counters of one host, under their own key prefix. A session of one host
 * is a key the other host's instance never reads, and each host has its own lockout counters.
 */
export function redisStoresForHost(redis: Redis, hostKey: string) {
  return redisStores(redis, { prefix: `auth:${hostKey}:` });
}
