/**
 * Walks the key names under one prefix with SCAN, a batch at a time, so a
 * large keyspace is never read in one reply. Only account deletion and
 * account export read this way (`listByUser`, `deleteByEmail`,
 * `listByEmail`): it is linear in the keys under the prefix, which is fine
 * for a rare call and avoids a per-user index that existing data would lack.
 */
import type { Redis } from 'ioredis';

const BATCH = 500;

/** The prefix with the glob characters of SCAN's MATCH escaped. */
function literal(prefix: string): string {
  return prefix.replace(/[*?[\]\\]/gu, (c) => `\\${c}`);
}

/** Calls `visit` once per batch of key names that start with `prefix`. */
export async function scanPrefix(
  redis: Redis,
  prefix: string,
  visit: (keys: readonly string[]) => Promise<void>,
): Promise<void> {
  const match = `${literal(prefix)}*`;
  let cursor = '0';

  do {
    const [next, keys] = await redis.scan(cursor, 'MATCH', match, 'COUNT', BATCH);

    cursor = next;

    if (keys.length > 0) await visit(keys);
  } while (cursor !== '0');
}
