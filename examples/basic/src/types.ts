import type { IncomingMessage, ServerResponse } from 'node:http';
import type { RequestMeta, StoredSession } from '@noctcore/auth';
import type { OAuthFlows } from '@noctcore/auth/oauth';
import type { PrismaMembershipStore } from '@noctcore/auth-prisma';
import type { AppAuth, Users } from './auth';
import type { Csrf } from './csrf';
import type { AppOptions } from './options';

/** The session the example's routes pass to the flows. */
export type Session = StoredSession<Record<string, never>>;

/** Everything the route modules share: built once in `createApp`. */
export interface App {
  readonly options: AppOptions;
  readonly auth: AppAuth;
  readonly users: Users;
  readonly members: PrismaMembershipStore;
  /** Null when no provider is configured. */
  readonly oauthFlows: OAuthFlows | null;
  readonly csrf: Csrf;
}

/** One request, parsed once: the routes read it and never touch the raw cookies themselves. */
export interface RequestContext {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly url: URL;
  readonly method: string;
  /** The JSON body of a POST, `{}` for anything else or for a body that is not a small JSON object. */
  readonly body: Record<string, unknown>;
  readonly cookies: ReadonlyMap<string, string>;
  /** The raw session cookie value, for logout. */
  readonly sessionToken: string | null;
  /** The live session, or null when signed out. */
  readonly session: Session | null;
  readonly meta: RequestMeta;
}

/** `match` holds the path, then the groups of a RegExp path. */
export type Handler = (rc: RequestContext, match: string[]) => void | Promise<void>;

/** One route. A string path matches exactly; a RegExp's groups arrive in `match`. */
export interface Route {
  readonly method: 'GET' | 'POST' | 'DELETE';
  readonly path: string | RegExp;
  /** False only for a route that reads no cookie, so there is nothing for CSRF to protect. */
  readonly csrf?: false;
  readonly handler: Handler;
}
