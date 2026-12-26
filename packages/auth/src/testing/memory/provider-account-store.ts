/**
 * An in-memory ProviderAccountStore with the guarantees the conformance suite
 * asks of real adapters: every check and write happens without an await in
 * the middle, so it is atomic on the event loop. For unit tests and
 * prototypes only.
 */
import type {
  ProviderAccountStore,
  ReplaceTokensInput,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from '../../ports/provider-accounts';
import { NOT_FOR_PRODUCTION } from '../../ports/production';
import { IN_MEMORY } from './in-memory';

const key = (provider: string, subject: string) => JSON.stringify([provider, subject]);

/** The account holds exactly these tokens: both ciphertexts and the expiry. */
const holds = (account: StoredProviderAccount, tokens: StoredProviderTokens) =>
  account.accessToken === tokens.accessToken &&
  account.refreshToken === tokens.refreshToken &&
  account.accessTokenExpiresAt === tokens.accessTokenExpiresAt;

export class MemoryProviderAccountStore implements ProviderAccountStore {
  readonly [NOT_FOR_PRODUCTION] = IN_MEMORY;

  /** [provider, subject] -> account */
  private readonly accounts = new Map<string, StoredProviderAccount>();

  async find(provider: string, subject: string): Promise<StoredProviderAccount | null> {
    const account = this.accounts.get(key(provider, subject));

    return account ? { ...account } : null;
  }

  async listByUser(userId: string): Promise<StoredProviderAccount[]> {
    return [...this.accounts.values()].filter((a) => a.userId === userId).map((a) => ({ ...a }));
  }

  async link(account: StoredProviderAccount): Promise<boolean> {
    if (this.accounts.has(key(account.provider, account.subject))) return false;
    if (this.ofUser(account.userId, account.provider)) return false;

    this.accounts.set(key(account.provider, account.subject), { ...account });

    return true;
  }

  async unlink(input: {
    userId: string;
    provider: string;
    requireAnother: boolean;
    subject?: string;
  }): Promise<UnlinkResult> {
    const account = this.ofUser(input.userId, input.provider);

    if (!account) return 'missing';
    if (input.subject !== undefined && account.subject !== input.subject) return 'missing';

    const others = [...this.accounts.values()].filter(
      (a) => a.userId === input.userId && a.provider !== input.provider,
    );

    if (input.requireAnother && others.length === 0) return 'last';

    this.accounts.delete(key(account.provider, account.subject));

    return 'unlinked';
  }

  async unlinkAll(userId: string): Promise<string[]> {
    const removed: string[] = [];

    for (const [at, account] of this.accounts)
      if (account.userId === userId) {
        this.accounts.delete(at);
        removed.push(account.provider);
      }

    return removed;
  }

  async setTokens(provider: string, subject: string, tokens: StoredProviderTokens): Promise<void> {
    const account = this.accounts.get(key(provider, subject));

    if (account) this.accounts.set(key(provider, subject), { ...account, ...tokens });
  }

  async replaceTokens(input: ReplaceTokensInput): Promise<boolean> {
    const at = key(input.provider, input.subject);
    const account = this.accounts.get(at);

    if (!account || account.userId !== input.userId || !holds(account, input.expected))
      return false;

    this.accounts.set(at, { ...account, ...input.tokens });

    return true;
  }

  private ofUser(userId: string, provider: string): StoredProviderAccount | undefined {
    return [...this.accounts.values()].find((a) => a.userId === userId && a.provider === provider);
  }
}
