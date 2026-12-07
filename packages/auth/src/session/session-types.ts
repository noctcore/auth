/** The session manager's options and the answers it gives. */
import type { StoredSession } from '../ports/stores';
import type { Duration } from '../shared/duration';
import type { RequestMeta } from '../shared/meta';

/** Anything with a zod-style `parse`: validates attributes read back from the store. */
export interface AttributeSchema<A> {
  parse(value: unknown): A;
}

export interface SessionOptions<A> {
  /** Lifetime of a session without "remember me". Default 24 h. */
  readonly absoluteTtl?: Duration;
  /** Lifetime with "remember me". Default 30 d. */
  readonly rememberMeTtl?: Duration;
  /** Idle limit, fixed or per session. Default 30 min, or 7 d with "remember me". */
  readonly idleTimeout?: Duration | ((context: { rememberMe: boolean; attributes: A }) => Duration);
  /** Minimum time between two `lastActiveAt` writes. Default 60 s. */
  readonly touchInterval?: Duration;
  /** Oldest sessions beyond this are evicted on mint, never the one being minted. Default 10; null for no cap. */
  readonly maxPerUser?: number | null;
  /** Validates the attributes on every read. Required when attributes are declared. */
  readonly attributes?: AttributeSchema<A>;
}

/**
 * Why a token was refused. `adopting` is `unknown` behind
 * `adoptLegacySessions`: no store knows the token, but another request may
 * still be adopting it, so its cookie is kept (`clearsSessionCookie`).
 */
export type SessionRefusal =
  'malformed' | 'unknown' | 'adopting' | 'expired' | 'idle' | 'epoch' | 'corrupt' | 'revoked';

export interface MintInput<A> {
  readonly userId: string;
  readonly attributes: A;
  readonly rememberMe: boolean;
  readonly persistentCookie: boolean;
  readonly authenticatedAt: number;
  /** The epoch read before the credential. Omit only when nothing was read that a revocation could race. */
  readonly epoch?: number;
  readonly meta: RequestMeta;
}

export type MintResult<A> =
  | {
      readonly ok: true;
      readonly token: string;
      readonly session: StoredSession<A>;
      /**
       * Store keys of the user's older sessions this mint deleted to stay
       * within `maxPerUser`, oldest first. Server-side only: the core maps them
       * to public handles (`IssuedSession.evictedHandles`).
       */
      readonly evicted: readonly string[];
    }
  | {
      readonly ok: false;
      readonly reason: 'epoch_fence';
      /**
       * Sessions a store that caps in its own write deleted before the fence
       * refused this login: still evictions, reported once like any other.
       * Usually empty.
       */
      readonly evicted: readonly string[];
    };

export type ValidateResult<A> =
  | { readonly ok: true; readonly session: StoredSession<A> }
  | { readonly ok: false; readonly reason: SessionRefusal };

/**
 * What `SessionManager.endToken` answers when the token named a session that
 * this call ended.
 */
export interface EndedSession {
  /** The session the token named. */
  readonly session: StoredSession;
  /**
   * False when the session was deleted. True when the delete failed and the
   * user's revocation epoch was bumped instead: the session stopped
   * validating, and so did every other session of the user.
   */
  readonly fenced: boolean;
  /**
   * Store keys of the sessions this call ended: the one session, or, when
   * fenced, every session of the user the epoch bump ended that the store
   * could still list (always including `session.id`).
   */
  readonly ended: readonly string[];
}
