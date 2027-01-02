/**
 * An in-memory UserStore with the guarantees the conformance suite asks of real
 * adapters. For unit tests and prototypes only.
 */
import { systemClock, type Clock } from '../../ports/clock';
import type {
  AccountState,
  AddPendingActionResult,
  AuthUser,
  DeleteUserOptions,
  DeleteUserResult,
  DisableAccountResult,
  DisabledAccount,
  DisabledFrom,
  DisabledTransitionResult,
  EmailChangeResult,
  EnableAccountResult,
  RemovePendingActionResult,
  UserStore,
  WithPasswordHash,
} from '../../ports/stores';
import type { NormalizedEmail } from '../../shared/email';
import { NOT_FOR_PRODUCTION } from '../../ports/production';
import { inMemory } from './in-memory';

interface UserRecord {
  id: string;
  email: string;
  emailVerified: boolean;
  passwordHash: string | null;
  deletedAt: number | null;
  disabled: DisabledAccount | null;
  /** The pending actions, sorted, each once. */
  actions: readonly string[];
}

/** Whether a held state is the one `from` names: its reason and request id. */
function sameState(held: DisabledAccount | null, from: DisabledFrom): boolean {
  return held !== null && held.reason === from.reason && (held.ref ?? null) === from.ref;
}

/** A copy of a state to hold, its `ref` only when it has one. */
function heldState(state: DisabledAccount): DisabledAccount {
  return {
    disabledAt: state.disabledAt,
    reason: state.reason,
    actor: state.actor,
    ...(state.ref === undefined ? {} : { ref: state.ref }),
  };
}

export class MemoryUserStore implements UserStore<AuthUser> {
  readonly [NOT_FOR_PRODUCTION] = inMemory();

  private readonly byId = new Map<string, UserRecord>();
  private sequence = 0;

  constructor(private readonly clock: Clock = systemClock) {}

  private view(record: UserRecord): AuthUser {
    return { id: record.id, email: record.email, emailVerified: record.emailVerified };
  }

  private live(record: UserRecord | undefined): record is UserRecord {
    return record !== undefined && record.deletedAt === null;
  }

  async findCredentialByEmail(email: NormalizedEmail): Promise<WithPasswordHash<AuthUser> | null> {
    for (const record of this.byId.values()) {
      if (record.email === email && this.live(record))
        return { ...this.view(record), passwordHash: record.passwordHash };
    }

    return null;
  }

  async findCredentialById(id: string): Promise<WithPasswordHash<AuthUser> | null> {
    const record = this.byId.get(id);

    return this.live(record) ? { ...this.view(record), passwordHash: record.passwordHash } : null;
  }

  async findById(id: string): Promise<AuthUser | null> {
    const record = this.byId.get(id);

    return this.live(record) ? this.view(record) : null;
  }

  async create(input: {
    email: NormalizedEmail;
    passwordHash: string | null;
  }): Promise<AuthUser | null> {
    // Unique on email across soft-deleted rows too, like a database constraint.
    for (const record of this.byId.values()) if (record.email === input.email) return null;

    const record: UserRecord = {
      id: `user_${++this.sequence}`,
      email: input.email,
      emailVerified: false,
      passwordHash: input.passwordHash,
      deletedAt: null,
      disabled: null,
      actions: [],
    };

    this.byId.set(record.id, record);

    return this.view(record);
  }

  async setPasswordHash(
    id: string,
    passwordHash: string,
    options: { readonly expected?: string | null; readonly email?: NormalizedEmail } = {},
  ): Promise<boolean> {
    const record = this.byId.get(id);

    if (!this.live(record)) return false;
    if (options.expected !== undefined && record.passwordHash !== options.expected) return false;
    if (options.email !== undefined && record.email !== options.email) return false;

    record.passwordHash = passwordHash;

    return true;
  }

  async markEmailVerified(id: string, email: NormalizedEmail): Promise<boolean> {
    const record = this.byId.get(id);

    if (!this.live(record) || record.email !== email) return false;

    record.emailVerified = true;

    return true;
  }

  async changeEmail(
    id: string,
    change: {
      readonly from: NormalizedEmail;
      readonly to: NormalizedEmail;
      readonly clearPassword?: boolean;
    },
  ): Promise<EmailChangeResult> {
    const record = this.byId.get(id);

    if (!this.live(record) || record.email !== change.from) return 'stale';

    // Unique across soft-deleted rows too, like the constraint `create` mimics.
    for (const other of this.byId.values())
      if (other !== record && other.email === change.to) return 'taken';

    record.email = change.to;
    record.emailVerified = true;

    if (change.clearPassword) record.passwordHash = null;

    return 'changed';
  }

  async findDisabled(id: string): Promise<DisabledAccount | null> {
    const record = this.byId.get(id);

    return this.live(record) && record.disabled ? { ...record.disabled } : null;
  }

  async disableAccount(id: string, state: DisabledAccount): Promise<DisableAccountResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';
    if (record.disabled) return 'already';

    record.disabled = heldState(state);

    return 'disabled';
  }

  async enableAccount(id: string): Promise<EnableAccountResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';
    if (!record.disabled) return 'already';

    record.disabled = null;

    return 'enabled';
  }

  async transitionDisabled(
    id: string,
    from: DisabledFrom | null,
    to: DisabledAccount | null,
  ): Promise<DisabledTransitionResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';

    const held = record.disabled;

    if (from === null ? held !== null : !sameState(held, from)) return 'stale';

    record.disabled = to && heldState(to);

    return 'done';
  }

  async findAccountState(id: string): Promise<AccountState | null> {
    const record = this.byId.get(id);

    return this.live(record)
      ? { disabled: record.disabled && { ...record.disabled }, pendingActions: [...record.actions] }
      : null;
  }

  async findPendingActions(id: string): Promise<readonly string[] | null> {
    const record = this.byId.get(id);

    return this.live(record) ? [...record.actions] : null;
  }

  async addPendingAction(id: string, action: string): Promise<AddPendingActionResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';
    if (record.actions.includes(action)) return 'already';

    record.actions = [...record.actions, action].sort();

    return 'added';
  }

  async removePendingAction(id: string, action: string): Promise<RemovePendingActionResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';
    if (!record.actions.includes(action)) return 'already';

    record.actions = record.actions.filter((held) => held !== action);

    return 'removed';
  }

  deleteUserProblem(): string | null {
    // Soft-deletes and deletes alike.
    return null;
  }

  async deleteUser(id: string, options: DeleteUserOptions = {}): Promise<DeleteUserResult> {
    const record = this.byId.get(id);

    if (!this.live(record)) return 'missing';

    if (!options.tombstone) {
      this.byId.delete(id);

      return 'deleted';
    }

    record.deletedAt = options.tombstone.deletedAt;
    record.email = options.tombstone.email;
    record.passwordHash = null;
    record.disabled = null;
    record.actions = [];

    return 'deleted';
  }

  /** Test helper: soft-delete a user. */
  async softDelete(id: string): Promise<void> {
    const record = this.byId.get(id);

    if (record) record.deletedAt = this.clock.now();
  }

  /** Test helper: change a user's email (as an email change flow would). */
  async setEmail(id: string, email: NormalizedEmail): Promise<void> {
    const record = this.byId.get(id);

    if (!record) return;

    record.email = email;
    record.emailVerified = false;
  }

  /** Test helper: give a user no password (a social-only account). */
  async clearPassword(id: string): Promise<void> {
    const record = this.byId.get(id);

    if (record) record.passwordHash = null;
  }
}
