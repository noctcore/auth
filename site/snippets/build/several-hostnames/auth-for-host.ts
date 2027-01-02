import {
  createAuth,
  type AuthConfig,
  type AuthUser,
  type Mailer,
  type PasswordHasher,
} from '@noctcore/auth';
import { allowedHost, type HostSettings } from './hosts.ts';

type Stores = AuthConfig<AuthUser, Record<string, never>, []>['stores'];

/**
 * What every host shares. One user base means one set of stores and one secret: a revocation,
 * a lockout budget and a reset-link sweep must reach every host's instance. For fully separate
 * user bases, make one factory per base.
 */
export interface HostDependencies {
  readonly hasher: PasswordHasher;
  readonly mailer: Mailer;
  /** The user, session, counter and token stores of the one user base all hosts serve. */
  readonly stores: Stores;
  /** The secret of that user base: keyed hashes made on one host must verify on the others. */
  readonly secret: string;
  /** Tests only, with stores from `@noctcore/auth/testing`: `createAuth` asks for it then, and refuses it in production. */
  readonly allowTestHelpers?: boolean;
}

function buildAuth(settings: HostSettings, deps: HostDependencies) {
  return createAuth({
    stores: deps.stores,
    password: { hasher: deps.hasher },
    secret: deps.secret,
    // Every link is the allowlisted origin plus a path: no request value reaches it.
    urls: {
      verifyEmail: (token) => `${settings.origin}/verify-email#${token}`,
      resetPassword: (token) => `${settings.origin}/reset-password#${token}`,
    },
    mailer: deps.mailer,
    ...(deps.allowTestHelpers ? { allowTestHelpers: true } : {}),
  });
}

export type HostAuth = ReturnType<typeof buildAuth>;

/**
 * One `createAuth` per allowlisted host, made on first use and kept. The cache is keyed by the
 * allowlist's key, so it can never hold more entries than the allowlist, whatever Host headers
 * arrive. A host that is not on the list gets no instance.
 */
export function hostAuthFactory(deps: HostDependencies) {
  const instances = new Map<string, HostAuth>();

  return {
    /**
     * The instance and settings for a `Host` header value, or null when the host is not
     * allowlisted. Call it once per request, before anything else reads the request.
     */
    resolve(host: string | undefined): { auth: HostAuth; settings: HostSettings } | null {
      const allowed = allowedHost(host);

      if (allowed === null) return null;

      let auth = instances.get(allowed.key);

      if (auth === undefined) {
        auth = buildAuth(allowed.settings, deps);
        instances.set(allowed.key, auth);
      }

      return { auth, settings: allowed.settings };
    },
    /** How many instances exist: never more than the allowlist has hosts. */
    get size(): number {
      return instances.size;
    },
  };
}
