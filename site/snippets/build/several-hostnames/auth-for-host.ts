import {
  createAuth,
  type AuthConfig,
  type AuthUser,
  type Mailer,
  type PasswordHasher,
} from '@noctcore/auth';
import { allowedHost, type HostSettings } from './hosts.ts';

type Stores = AuthConfig<AuthUser, Record<string, never>, []>['stores'];

/** What every host shares, and what is made per host. */
export interface HostDependencies {
  readonly hasher: PasswordHasher;
  readonly mailer: Mailer;
  /** Called once per allowlisted host: its own stores, so its own key space. */
  readonly stores: (hostKey: string) => Stores;
  /** One secret per host: codes, device cookies and session handles of one never verify on another. */
  readonly secret: (hostKey: string) => string;
}

function buildAuth(hostKey: string, settings: HostSettings, deps: HostDependencies) {
  return createAuth({
    stores: deps.stores(hostKey),
    password: { hasher: deps.hasher },
    secret: deps.secret(hostKey),
    // Every link is the allowlisted origin plus a path: no request value reaches it.
    urls: {
      verifyEmail: (token) => `${settings.origin}/verify-email#${token}`,
      resetPassword: (token) => `${settings.origin}/reset-password#${token}`,
    },
    mailer: deps.mailer,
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
        auth = buildAuth(allowed.key, allowed.settings, deps);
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
