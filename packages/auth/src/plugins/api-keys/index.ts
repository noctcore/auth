/**
 * @noctcore/auth/api-keys: machine credentials for bots, scripts and CLIs,
 * apart from user sessions: hashed, scoped, expiring, revocable and shown
 * once.
 *
 * A key is `<prefix>_<key id>_<secret>`: the prefix names your app's keys
 * so secret scanners find leaked ones, the id is public, the secret is 256
 * random bits stored only as a SHA-256. Creating needs a live, freshly
 * authenticated session and the second factor (through the
 * `beforeSensitiveAction` hooks the two-factor plugin implements), so a key
 * can never create a key. Scopes come from your allowlist, never grow after
 * creation, and every use is capped by `permits` for the owner as they stand
 * now. Keys are read only from the `Authorization` header.
 *
 * ```ts
 * const auth = createAuth({
 *   ...config,
 *   plugins: [apiKeys({ store, prefix: 'acme', scopes: ['repo:read'], permits, isActive })],
 * });
 * const created = await auth.apiKeys.create({ session, name: 'CI', scopes: ['repo:read'], expiresIn: '90d', meta });
 * // Node: pass req.headersDistinct, so a header sent twice is seen as twice.
 * const key = await auth.apiKeys.verify({ headers: req.headersDistinct, url: req.url, meta });
 * if (key.ok) await auth.apiKeys.requireScope(key.value, 'repo:read');
 * ```
 *
 * Guide: Learn, "API keys"; Build, "API keys".
 */
import {
  authorizeCreation,
  createApiKey,
  createFromGrant,
  voidGrant,
  type CreateApiKeyInput,
} from './create';
import { keyPattern } from './format';
import { GRANT_FLOWS, type GrantFlows } from './grants';
import {
  listApiKeys,
  revokeAllApiKeys,
  revokeAllForUser,
  revokeApiKey,
  revokeLeaked,
  revokeForDisabled,
  revokeWhileSecuring,
  revokeWithSessions,
  type RevokeApiKeyInput,
} from './manage';
import { resolveSettings, type ApiKeysOptions } from './options';
import type { Context, Runtime } from './runtime';
import { requireScope, verifyApiKey, type VerifiedApiKey, type VerifyApiKeyInput } from './verify';
import type { SecuringReason } from '../../core/hooks';
import { definePlugin } from '../../core/plugins';
import type { StoredSession } from '../../ports/stores';
import { AuthConfigError } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

export { CREATE_ACTION } from './create';
export type { CreateApiKeyInput, CreatedApiKey, CreationGrant } from './create';
export type { RevokeApiKeyInput } from './manage';
export { NO_DISABLED_ACCOUNTS, NON_EXPIRING_OPT_IN } from './options';
export type { ApiKeyPermission, ApiKeysOptions, AttemptRule } from './options';
export type { ApiKeyView } from './runtime';
export type { HeaderSource, VerifiedApiKey, VerifyApiKeyInput } from './verify';
export type { ApiKeyStore, StoredApiKey } from '../../ports/api-keys';

/**
 * The API keys plugin. `A` is the app's session attribute type, so the
 * sessions the flows take are typed like the core's.
 */
export function apiKeys<A = Record<string, never>>(options: ApiKeysOptions) {
  const settings = resolveSettings(options);
  let runtime: Runtime | null = null;

  const plugin = definePlugin({
    id: 'apiKeys',
    stores: { store: options.store },
    hooks: {
      // An allowlist of reasons: a reason the core or an app adds later
      // revokes nothing until the app lists it. A listed reason through
      // which the owner takes the account back (a password reset or change,
      // an email revert, signing out everywhere) revokes the keys inside the
      // revocation, before and after the sessions go, and a store failure
      // fails the flow. Every listed reason also revokes them once the
      // sessions are gone, so a plugin that reports a revocation itself
      // (notifyRevoked) is heard too; after `secureAccount` that run finds
      // nothing and writes no audit row. During a key store outage one
      // securing revocation tries three times (before, the sessions report,
      // after) and writes a refused row for each: the hooks cannot tell one
      // revocation from the next without state that a crash or a concurrent
      // revocation could leave out of step, and an extra row is safer than a
      // skipped revoke.
      secureAccount: async ({ userId, reason }: { userId: string; reason: SecuringReason }) => {
        if (runtime && settings.revokeWithSessions.has(reason))
          await revokeWhileSecuring(runtime, userId, reason);
      },
      onSessionsRevoked: async ({ userId, reason }: { userId: string; reason: string }) => {
        if (runtime && settings.revokeWithSessions.has(reason))
          await revokeWithSessions(runtime, userId, reason);
      },
      // A closed account keeps no key, whatever `revokeWithSessions` lists.
      onAccountDisabled: async ({ userId }: { userId: string }) => {
        if (runtime) await revokeForDisabled(runtime, userId);
      },
      // An erased account keeps no key; a store failure fails the erasure.
      onAccountDeleted: async ({ userId }: { userId: string }) => {
        await options.store.revokeAll(userId);
      },
      // Each key's public start, name and dates; never the hash.
      accountExport: async ({ userId }: { userId: string }) => ({
        apiKeys: (await options.store.listByUser(userId)).map((key) => ({
          prefix: `${settings.prefix}_${key.id}`,
          name: key.name,
          createdAt: key.createdAt,
          expiresAt: key.expiresAt,
          lastUsedAt: key.lastUsedAt,
        })),
      }),
    },
    flows: (context) => {
      if (runtime) throw new AuthConfigError('apiKeys: one plugin instance per createAuth');

      const r: Runtime = {
        core: context as Context,
        store: options.store,
        settings,
        pattern: keyPattern(settings.prefix),
        verified: new WeakSet(),
      };

      runtime = r;

      if (settings.allowNonExpiring)
        r.core.logger.warn(
          'apiKeys: allowNonExpiring is on, so a key created without an expiry stays valid until revoked',
          {},
        );

      if (settings.unknownReasons.length > 0)
        r.core.logger.warn('apiKeys: revokeWithSessions names reasons no built-in flow sends', {
          reasons: settings.unknownReasons.join(', '),
        });

      // An app that asks its own second factor through beforePasswordChange
      // and not beforeSensitiveAction would let keys be made without it.
      if (
        r.core.hooks.beforePasswordChange.length > 0 &&
        r.core.hooks.beforeSensitiveAction.length === 0
      )
        r.core.logger.warn(
          'apiKeys: beforePasswordChange hooks are set but no beforeSensitiveAction hook, so creating a key asks for no second factor',
          {},
        );

      const allowedScopes: readonly string[] = Object.freeze([...settings.scopes]);

      return {
        /**
         * The scopes the allowlist holds, read only: a route that asks for a
         * scope outside it can be refused where it is defined, because
         * `requireScope` refuses such a scope on every request.
         */
        allowedScopes,
        /**
         * Creates a key for the session's owner and returns it once. Needs a
         * fresh session and the second factor (a step-up, or `secondFactor`).
         */
        create: (input: CreateApiKeyInput<A>) => createApiKey(r, input),
        /**
         * The checks of `create`, answered with a one-time grant instead of
         * the key: for a device-code login, approved in the browser now and
         * redeemed by the polling CLI with `createFromGrant`.
         */
        authorizeCreation: (input: CreateApiKeyInput<A>) => authorizeCreation(r, input),
        /** Creates the key a grant was issued for, once, and returns it. */
        createFromGrant: (input: { grant: string; meta: RequestMeta }) => createFromGrant(r, input),
        /** Checks the key in the `Authorization` header: the owner, the key id and its scopes. */
        verify: (input: VerifyApiKeyInput) => verifyApiKey(r, input),
        /** Refuses unless the verified key holds `scope` and `permits` allows its owner now. */
        requireScope: (verified: VerifiedApiKey, scope: string, meta?: RequestMeta) =>
          requireScope(r, verified, scope, meta),
        /** The session owner's keys: prefix, name, scopes, created, last used, expiry. */
        list: (input: { session: StoredSession<A>; meta: RequestMeta }) => listApiKeys(r, input),
        /** Revokes one of the session owner's keys; the next request with it is refused. */
        revoke: (input: RevokeApiKeyInput<A>) => revokeApiKey(r, input),
        /** Revokes every key of the session's owner. */
        revokeAll: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
          revokeAllApiKeys(r, input),
        /**
         * Revokes every key of a user, with no session: for an admin, a
         * support tool or a user your app disables. Call it only after your
         * own checks.
         */
        revokeAllForUser: (input: { userId: string; meta?: RequestMeta }) =>
          revokeAllForUser(r, input),
        /**
         * Revokes a key a secret scanner reported as leaked, only if the
         * whole key (id and secret) is a live key: for your scanner alert
         * endpoint, after you checked the report's signature.
         */
        revokeLeaked: (input: { token: string; meta?: RequestMeta }) => revokeLeaked(r, input),
      };
    },
  });

  // For the device-code plugin, which mints its key through a grant.
  const grantFlows = (): GrantFlows | null => {
    const r = runtime;

    return r
      ? {
          context: r.core,
          authorizeCreation: (input, tokenHash) => authorizeCreation(r, input, tokenHash),
          voidGrant: (keyId, tokenHash) => voidGrant(r, keyId, tokenHash),
          createFromGrant: (input) => createFromGrant(r, input),
        }
      : null;
  };

  Object.defineProperty(plugin, GRANT_FLOWS, { value: grantFlows });

  return plugin;
}
