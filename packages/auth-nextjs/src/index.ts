/**
 * @noctcore/auth-nextjs: the Next.js App Router adapter for @noctcore/auth.
 *
 * Server-only: it reads `next/headers` and must never be imported into a
 * Client Component (the `server-only` import below fails such a build).
 *
 * Guide: Build, "Use with Next.js".
 */
import 'server-only';

export { createNextAuth, type NextAuth } from './create';
export type { EntryContext, EntryOptions, SessionMode } from './action';
export type { ApiKeyContext, ApiKeyRefusalCode, ApiKeyRouteOptions } from './api-key';
export type { CsrfMode } from './csrf';
export {
  MAX_TRUSTED_HOPS,
  type NextApiKeyFlows,
  type NextAuthCore,
  type NextAuthOptions,
  type NextCsrfOptions,
} from './options';
export type { PresenceProxy, PresenceProxyOptions } from './proxy';
export { NO_STORE } from './scope';
export type { GuardOptions, GuardResult, Refusal, RefusalCode, SignedIn } from './state';
export type { SessionExtras, SessionToWrite, SessionWriter } from './writers';
