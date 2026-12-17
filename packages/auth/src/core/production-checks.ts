/**
 * The catalogue of the production readiness check (production-check.ts):
 * every check id, its severity, what a passing configuration has and its
 * docs link. Data only, with no import, so the docs site renders its table
 * from it and a command can print it without loading the check.
 */
/** The id of each check, as a finding and the docs anchor (`#check-<id>`) name it. */
export type ProductionCheckId =
  | 'auth-source'
  | 'cookie-secure'
  | 'trusted-hops'
  | 'csrf-origins'
  | 'secret'
  | 'previous-secret'
  | 'secret-distinct'
  | 'user-store'
  | 'session-store'
  | 'token-store'
  | 'throttle-store'
  | 'plugin-store'
  | 'password-hasher'
  | 'mailer'
  | 'breach-check'
  | 'audit-sink';

/** `error` stops a production start under the boot assertion; `warning` is only reported. */
export type ProductionSeverity = 'error' | 'warning';

export interface ProductionFinding {
  readonly id: ProductionCheckId;
  readonly severity: ProductionSeverity;
  /** What is wrong and what to set. Never a secret value. */
  readonly message: string;
  /** The line of the "Going to production" page this check stands for. */
  readonly docs: string;
}

/** One check of the catalogue: its severity and what it looks at. */
export interface ProductionCheckEntry {
  readonly severity: ProductionSeverity;
  /** What a passing configuration has, in one line. */
  readonly expects: string;
}

/**
 * Every check, in the order findings are reported. The docs page renders its
 * table from this catalogue; the `info` command can print it.
 */
export const PRODUCTION_CHECKS: Readonly<Record<ProductionCheckId, ProductionCheckEntry>> = {
  'auth-source': {
    severity: 'error',
    expects:
      'The value checked is a `createAuth(...)` result or its config, so the checks below can read it.',
  },
  'cookie-secure': {
    severity: 'error',
    expects: '`session.cookie.secure` is on (the default), so the cookie is `__Host-` and Secure.',
  },
  'trusted-hops': {
    severity: 'error',
    expects:
      '`trustedHops` is set: the number of proxies, a list of their addresses, or `0` when none.',
  },
  'csrf-origins': {
    severity: 'error',
    expects:
      '`csrf.allowedOrigins` (with `crossSiteOrigins`) is not empty and names no localhost or loopback origin.',
  },
  secret: {
    severity: 'error',
    expects: '`secret` is set, as a string or bytes, at least 32 bytes long.',
  },
  'previous-secret': {
    severity: 'error',
    expects:
      'Each `previousSecret` is a string or bytes of at least 32 bytes, different from `secret` and from each other.',
  },
  'secret-distinct': {
    severity: 'error',
    expects: 'No CSRF secret equals `secret` or a `previousSecret`.',
  },
  'user-store': {
    severity: 'error',
    expects: '`stores.users` is set and not marked not for production (an in-memory store).',
  },
  'session-store': {
    severity: 'error',
    expects: '`stores.sessions` is set and not marked not for production (an in-memory store).',
  },
  'token-store': {
    severity: 'error',
    expects: '`stores.tokens` is set and not marked not for production (an in-memory store).',
  },
  'throttle-store': {
    severity: 'error',
    expects: '`stores.counters` is set and not marked not for production (an in-memory store).',
  },
  'plugin-store': {
    severity: 'error',
    expects:
      'Each store a plugin declares (`twoFactor`, `apiKeys`, `deviceCode`, `invitations`, `membership`, `oauth`) is set and not marked not for production.',
  },
  'password-hasher': {
    severity: 'error',
    expects: '`password.hasher` is set and not marked not for production (the plain test hasher).',
  },
  mailer: {
    severity: 'error',
    expects: '`mailer` is set and not marked not for production (a console or recording mailer).',
  },
  'breach-check': {
    severity: 'warning',
    expects: '`password.breachCheck` is a checker, such as `pwnedPasswords()`.',
  },
  'audit-sink': {
    severity: 'warning',
    expects: '`audit` is set and not marked not for production (the recording sink).',
  },
};

const PRODUCTION_DOCS = 'https://noctcore.github.io/auth/start/going-to-production/';

/** The docs link of a check: its line on the "Going to production" page. */
export function productionCheckDocs(id: ProductionCheckId): string {
  return `${PRODUCTION_DOCS}#check-${id}`;
}
