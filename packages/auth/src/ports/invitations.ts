/**
 * The contract the invitations plugin (`@noctcore/auth/invitations`) is
 * handed: pending invitations, each bound to one scope and one normalised
 * address, found by a hash of its token and spent exactly once.
 *
 * Every write that must not happen twice is atomic, and the conformance suite
 * in `@noctcore/auth/testing` (`invitationStoreConformance`) checks it:
 *
 * - `consume` removes and returns an invitation in one step: of many
 *   concurrent callers exactly one gets it, so two clicks or two browsers
 *   cannot both accept;
 * - `create` refuses a second live invitation for the same scope and address,
 *   also under concurrency, so repeated invitations cannot flood a mailbox.
 *
 * Guide: Build, "Invitations".
 */

/** A pending invitation as stored. Never the token: only its hash. */
export interface StoredInvitation {
  /** A random id, safe to show to admins and to pass to `revoke`. */
  readonly id: string;
  /**
   * SHA-256 of the token (lowercase hex), under no key, so it survives a
   * rotation of the server secret. Rows written before 0.6 hold an HMAC under
   * a key derived from the secret; the plugin no longer finds those. Opaque to the store.
   */
  readonly hash: string;
  /** The app's scope id: a tenant, organisation or team. */
  readonly scope: string;
  /** The invited address, normalised. */
  readonly email: string;
  readonly inviterId: string;
  /** What the app wants to remember about the invitation (a role, say). */
  readonly payload: Readonly<Record<string, string>>;
  /** ms since the epoch. */
  readonly createdAt: number;
  /** ms since the epoch. An invitation at or past it is never accepted. */
  readonly expiresAt: number;
}

export interface InvitationStore {
  /**
   * Stores the invitation unless a live one (expiring after `now`) exists for
   * the same scope and address: then false, and nothing written. An expired
   * one is replaced. Of many concurrent creates for one scope and address, at
   * most one gets true. The store may drop an invitation after `expiresAt`.
   */
  create(invitation: StoredInvitation, now: number): Promise<boolean>;
  /** The invitation with this hash (expired or not: the caller checks). */
  findByHash(hash: string): Promise<StoredInvitation | null>;
  /** Atomically removes and returns the invitation: of many concurrent callers exactly one gets it. */
  consume(hash: string): Promise<StoredInvitation | null>;
  /** The scope's invitations that expire after `now`, in no particular order. */
  listByScope(scope: string, now: number): Promise<StoredInvitation[]>;
  /** Deletes the invitation with this id if it belongs to `scope`; whether it did. */
  revoke(scope: string, id: string): Promise<boolean>;
  /** Deletes every invitation `inviterId` sent, or with `scope` only those to that scope. */
  deleteByInviter(inviterId: string, scope?: string): Promise<void>;
  /**
   * Deletes every invitation to this normalised address, in every scope,
   * expired or not: the invitations a deleted account received. An exact
   * match is right: `create` stores the address through the core's
   * normalisation, and the account's address went through the same one at
   * sign-up or email change (an app that changes its normalisation migrates
   * both). The walk may miss an invitation created while it runs, as Redis
   * SCAN does; an invitation to the address of a deleted account names no
   * user and is accepted only by whoever signs up with the address next,
   * which a new sign-up may do anyway. Optional, so
   * stores written before it still compile; deleting an account with the
   * invitations plugin needs it and throws `AuthConfigError` before
   * anything is written without it.
   */
  deleteByEmail?(email: string): Promise<void>;
  /**
   * Every invitation `inviterId` sent that the store still holds, in every
   * scope, in no particular order (one past its expiry too, until the store
   * drops it). Optional, with `listByEmail`: exporting an account
   * with the invitations plugin needs both and throws `AuthConfigError`
   * without them.
   */
  listByInviter?(inviterId: string): Promise<StoredInvitation[]>;
  /**
   * Every invitation to this normalised address that the store still holds,
   * in every scope, in no particular order: the invitations an account
   * received, matched exactly as `deleteByEmail` matches.
   */
  listByEmail?(email: string): Promise<StoredInvitation[]>;
}
