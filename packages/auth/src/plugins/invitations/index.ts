/**
 * @noctcore/auth/invitations: invite someone to a scope by email, and let them
 * accept into their account or create one from the link, without the
 * invitation becoming a way to take over an account or to learn which
 * addresses have one.
 *
 * Tokens are 256 random bits, stored only as a SHA-256 (so they survive a
 * rotation of the server secret), single use (spent atomically by the store)
 * and bound to the invited address. Creating needs a session and the app's
 * `authorize`; accepting needs the invited address, verified, and a session
 * of its account unless `acceptWithoutSession` is on. The plugin never scopes data: `onAccept` says what an accepted
 * invitation means.
 *
 * ```ts
 * const auth = createAuth({
 *   ...config,
 *   plugins: [invitations({ store, authorize, onAccept, url: (t) => `${origin}/invite#${t}` })],
 * });
 * await auth.invitations.create({ session, scope: orgId, email, payload: { role: 'member' }, meta });
 * ```
 *
 * Guide: Build, "Invitations".
 */
import {
  acceptInvitation,
  registerByInvitation,
  type AcceptInvitationInput,
  type RegisterByInvitationInput,
} from './accept';
import {
  createInvitation,
  listInvitations,
  revokeInvitation,
  type CreateInvitationInput,
  type ListInvitationsInput,
  type RevokeInvitationInput,
} from './manage';
import { resolveSettings, type InvitationsOptions } from './options';
import type { Context, Runtime } from './runtime';
import { definePlugin } from '../../core/plugins';
import type { ExportedInvitations } from '../../ports/account-export';
import type { InvitationStore } from '../../ports/invitations';
import { AuthConfigError } from '../../shared/errors';

export type {
  AcceptInvitationInput,
  RegisterByInvitationInput,
  RegisteredByInvitation,
} from './accept';
export type {
  CreatedInvitation,
  CreateInvitationInput,
  ListInvitationsInput,
  RevokeInvitationInput,
} from './manage';
export type {
  AcceptedInvitation,
  AttemptRule,
  InvitationAction,
  InvitationRequest,
  InvitationsOptions,
} from './options';
export type { InvitationView } from './runtime';
export type { InvitationStore, StoredInvitation } from '../../ports/invitations';

/**
 * Revocation reasons after which an inviter's pending invitations are kept:
 * ending sessions the user still controls says nothing about their right to
 * invite. `two-factor-enabled` (which signs out the other devices after an
 * upgrade) and `reauthenticate` (a step-up replaces one session) count with
 * them, like `revoke-others`. Every other reason (sign
 * out everywhere, a password reset or change, a membership change, any reason
 * the app adds) deletes them: in the revocation's scope when it names one,
 * otherwise in every scope.
 */
const KEEPS_INVITATIONS: ReadonlySet<string> = new Set([
  'logout',
  'revoke-one',
  'revoke-others',
  'evicted',
  'reauthenticate',
  'email-verified',
  'two-factor-enabled',
]);

/** The store's `deleteByEmail`; `AuthConfigError` for a store without it. */
function receivedDeleter(store: InvitationStore): (email: string) => Promise<void> {
  if (typeof store.deleteByEmail !== 'function')
    throw new AuthConfigError(
      'invitations: deleting an account needs an invitation store with deleteByEmail',
    );

  return (email) => (store.deleteByEmail as (email: string) => Promise<void>).call(store, email);
}

type ListingStore = InvitationStore &
  Required<Pick<InvitationStore, 'listByInviter' | 'listByEmail'>>;

/**
 * The `accountExport` section: the invitations the account sent, and those
 * to its address (none when the user store holds no address for it).
 * `AuthConfigError` for a store without `listByInviter` and `listByEmail`.
 */
async function exportInvitations(
  store: InvitationStore,
  userId: string,
  email: string | null,
): Promise<{ readonly invitations: ExportedInvitations }> {
  if (typeof store.listByInviter !== 'function' || typeof store.listByEmail !== 'function')
    throw new AuthConfigError(
      'invitations: exporting an account needs an invitation store with listByInviter and listByEmail',
    );

  const listing = store as ListingStore;

  const [sent, received] = await Promise.all([
    listing.listByInviter(userId),
    email === null ? [] : listing.listByEmail(email),
  ]);

  return {
    invitations: {
      sent: sent.map((i) => ({
        scope: i.scope,
        email: i.email,
        createdAt: i.createdAt,
        expiresAt: i.expiresAt,
      })),
      received: received.map((i) => ({
        scope: i.scope,
        inviterId: i.inviterId,
        createdAt: i.createdAt,
        expiresAt: i.expiresAt,
      })),
    },
  };
}

/**
 * The invitations plugin. `A` is the app's session attribute type, so the
 * sessions the flows take and issue are typed like the core's.
 */
export function invitations<A = Record<string, never>>(options: InvitationsOptions) {
  const settings = resolveSettings(options);
  let runtime: Runtime | null = null;

  return definePlugin({
    id: 'invitations',
    stores: { store: options.store },
    hooks: {
      onSessionsRevoked: async ({
        userId,
        reason,
        scope,
      }: {
        userId: string;
        reason: string;
        scope?: string;
      }) => {
        if (!KEEPS_INVITATIONS.has(reason)) await options.store.deleteByInviter(userId, scope);
      },
      // A closed account's pending invitations go, in every scope; a store
      // failure fails `disable` (the revocation above only logs one).
      onAccountDisabled: async ({ userId }: { userId: string }) => {
        await options.store.deleteByInviter(userId);
      },
      // Checked before anything is written: an erasure must reach the
      // invitations the account received too.
      beforeAccountDeletion: () => {
        receivedDeleter(options.store);
      },
      // An erased account's invitations go: those it sent, and those to its address.
      onAccountDeleted: async ({ userId, email }: { userId: string; email: string }) => {
        await options.store.deleteByInviter(userId);
        await receivedDeleter(options.store)(email);
      },
      // Once more after the user row went: an invitation to the address that
      // landed after the walk above (Redis SCAN can miss one written meanwhile).
      afterAccountDeleted: async ({ userId, email }: { userId: string; email: string }) => {
        await options.store.deleteByInviter(userId);
        await receivedDeleter(options.store)(email);
      },
      accountExport: ({ userId, email }: { userId: string; email: string | null }) =>
        exportInvitations(options.store, userId, email),
    },
    flows: (context) => {
      if (runtime) throw new AuthConfigError('invitations: one plugin instance per createAuth');

      const r: Runtime = { core: context as Context, store: options.store, settings };

      runtime = r;

      return {
        /** Invites an address to a scope and mails the link. */
        create: (input: CreateInvitationInput<A>) => createInvitation(r, input),
        /** The scope's pending invitations. */
        list: (input: ListInvitationsInput<A>) => listInvitations(r, input),
        /** Withdraws a pending invitation. */
        revoke: (input: RevokeInvitationInput<A>) => revokeInvitation(r, input),
        /**
         * Accepts into the account with the invited, verified address: the
         * signed-in one, or with `acceptWithoutSession` and `session: null`
         * the one that holds the address. Issues no session.
         */
        accept: (input: AcceptInvitationInput<A>) => acceptInvitation(r, input),
        /** Creates the account for an address that has none, and signs it in. */
        register: (input: RegisterByInvitationInput) => registerByInvitation<A>(r, input),
      };
    },
  });
}
