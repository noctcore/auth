/**
 * An in-memory ApiKeyStore with the guarantees the conformance suite asks of
 * real adapters: every check and write happens without an await in the
 * middle, so it is atomic on the event loop. For unit tests and prototypes only.
 */
import type { ApiKeyStore, StoredApiKey } from '../../ports/api-keys';
import { NOT_FOR_PRODUCTION } from '../../ports/production';
import { IN_MEMORY } from './in-memory';

export class MemoryApiKeyStore implements ApiKeyStore {
  readonly [NOT_FOR_PRODUCTION] = IN_MEMORY;

  /** id -> key */
  private readonly keys = new Map<string, StoredApiKey>();

  async create(key: StoredApiKey): Promise<boolean> {
    if (this.keys.has(key.id)) return false;

    this.keys.set(key.id, copy(key));

    return true;
  }

  async find(id: string): Promise<StoredApiKey | null> {
    const key = this.keys.get(id);

    return key ? copy(key) : null;
  }

  async listByUser(userId: string): Promise<StoredApiKey[]> {
    return [...this.keys.values()].filter((key) => key.userId === userId).map(copy);
  }

  async revoke(userId: string, id: string): Promise<boolean> {
    if (this.keys.get(id)?.userId !== userId) return false;

    return this.keys.delete(id);
  }

  async revokeAll(userId: string): Promise<string[]> {
    const removed: string[] = [];

    for (const [id, key] of this.keys) {
      if (key.userId !== userId) continue;

      this.keys.delete(id);
      removed.push(id);
    }

    return removed;
  }

  async touchLastUsed(id: string, at: number, staleBefore: number): Promise<boolean> {
    const key = this.keys.get(id);

    if (!key || (key.lastUsedAt !== null && key.lastUsedAt > staleBefore)) return false;

    this.keys.set(id, { ...key, lastUsedAt: at });

    return true;
  }
}

function copy(key: StoredApiKey): StoredApiKey {
  return { ...key, scopes: [...key.scopes] };
}
