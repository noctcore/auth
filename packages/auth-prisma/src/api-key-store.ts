/**
 * The API keys plugin's store on the `AuthApiKey` table from
 * `prisma/auth.prisma`.
 *
 * - `create` relies on the primary key: a taken id fails with P2002 and
 *   answers false.
 * - `revoke` is one `DELETE ... WHERE id AND userId`: of many concurrent
 *   revokes exactly one counts a row.
 * - `touchLastUsed` is one `UPDATE ... WHERE id AND (lastUsedAt IS NULL OR
 *   lastUsedAt <= staleBefore)`: the database re-checks the condition on the
 *   locked row, so of many concurrent writes at most one counts, and an
 *   update never inserts, so a revoked key stays gone.
 *
 * Expired rows stay until they are revoked; sweep them with
 * `deleteMany({ where: { expiresAt: { lte: new Date() } } })` if needed.
 */
import type { ApiKeyStore, StoredApiKey } from '@noctcore/auth';
import type { PrismaApiKeyDelegate } from './delegates';
import { P2002, prismaCode } from './prisma-errors';

interface ApiKeyRow {
  id: string;
  userId: string;
  name: string;
  hash: string;
  scopes: unknown;
  createdAt: Date;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
}

const toDate = (ms: number | null): Date | null => (ms === null ? null : new Date(ms));
const toMs = (date: Date | null): number | null => (date === null ? null : date.getTime());

function toKey(row: ApiKeyRow): StoredApiKey {
  return {
    id: row.id,
    userId: row.userId,
    name: row.name,
    hash: row.hash,
    scopes: [...(row.scopes as string[])],
    createdAt: row.createdAt.getTime(),
    expiresAt: toMs(row.expiresAt),
    lastUsedAt: toMs(row.lastUsedAt),
  };
}

/** The `ApiKeyStore` on the `AuthApiKey` table from `prisma/auth.prisma`. */
export class PrismaApiKeyStore implements ApiKeyStore {
  /** `prisma.authApiKey` */
  constructor(private readonly delegate: PrismaApiKeyDelegate) {}

  async create(key: StoredApiKey): Promise<boolean> {
    try {
      await this.delegate.create({
        data: {
          id: key.id,
          userId: key.userId,
          name: key.name,
          hash: key.hash,
          scopes: [...key.scopes],
          createdAt: new Date(key.createdAt),
          expiresAt: toDate(key.expiresAt),
          lastUsedAt: toDate(key.lastUsedAt),
        },
      });

      return true;
    } catch (error) {
      if (prismaCode(error) === P2002) return false;

      throw error;
    }
  }

  async find(id: string): Promise<StoredApiKey | null> {
    const row = (await this.delegate.findUnique({ where: { id } })) as ApiKeyRow | null;

    return row ? toKey(row) : null;
  }

  async listByUser(userId: string): Promise<StoredApiKey[]> {
    const rows = (await this.delegate.findMany({ where: { userId } })) as ApiKeyRow[];

    return rows.map(toKey);
  }

  async revoke(userId: string, id: string): Promise<boolean> {
    const { count } = await this.delegate.deleteMany({ where: { id, userId } });

    return count > 0;
  }

  async revokeAll(userId: string): Promise<string[]> {
    // Read, then delete exactly the rows read: a key created in between is
    // neither reported nor deleted, and a concurrent revoke reports each id
    // at most once between them.
    const rows = (await this.delegate.findMany({
      where: { userId },
      select: { id: true },
    })) as { id: string }[];

    const removed: string[] = [];

    for (const { id } of rows)
      if ((await this.delegate.deleteMany({ where: { id, userId } })).count > 0) removed.push(id);

    return removed;
  }

  async touchLastUsed(id: string, at: number, staleBefore: number): Promise<boolean> {
    const { count } = await this.delegate.updateMany({
      where: {
        id,
        OR: [{ lastUsedAt: null }, { lastUsedAt: { lte: new Date(staleBefore) } }],
      },
      data: { lastUsedAt: new Date(at) },
    });

    return count > 0;
  }
}
