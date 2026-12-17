/**
 * The production readiness check: the items of the "Going to production"
 * page that can be read from the configuration at run time, each reported as
 * a finding with an id, a severity, a message and the page section that
 * explains it.
 *
 * `checkProduction` only reports. `assertProductionReady` is the opt-in boot
 * assertion: when `NODE_ENV` is `production` it throws on every error-level
 * finding the app has not accepted by id. The framework kits run it on boot
 * through `productionCheckOnBoot` (their `productionCheck` option).
 *
 * A finding's message never carries a secret value: it names the setting and
 * what is wrong with it, never the bytes.
 */
import { encodeHexLowerCase } from '@oslojs/encoding';
import { secretsEqual } from '../crypto/hash';
import { MIN_SECRET_BYTES } from '../crypto/keys';
import type { TrustedHops } from '../http/ip';
import { notForProductionReason } from '../ports/production';
import { isBytes } from '../shared/bytes';
import { AuthConfigError } from '../shared/errors';
import {
  PRODUCTION_CHECKS,
  productionCheckDocs,
  type ProductionCheckId,
  type ProductionFinding,
} from './production-checks';

/** What the CSRF layer was given, as far as the check reads it. */
export interface ProductionCsrfInput {
  readonly allowedOrigins?: readonly string[] | undefined;
  readonly crossSiteOrigins?: readonly string[] | undefined;
  /** Compared with the auth secrets for `secret-distinct`. Left out: that check is skipped. */
  readonly secrets?: readonly (string | Uint8Array)[] | undefined;
}

/**
 * The adapter's settings the core config does not hold. A kit passes its
 * own; a core-only app passes what its request handling uses.
 */
export interface ProductionCheckOptions {
  /** The proxy setting the client IP is read with. Left out: `trusted-hops` reports it unset. */
  readonly trustedHops?: TrustedHops | undefined;
  /** The CSRF settings. Left out: `csrf-origins` reports no allowed origin. */
  readonly csrf?: ProductionCsrfInput | undefined;
}

/** A collaborator as the check sees it: missing, marked not for production (and why), or fine. */
type Presence =
  | { readonly kind: 'missing' }
  | { readonly kind: 'marked'; readonly reason: string }
  | { readonly kind: 'ok' };

/** What `createAuth` records of its config for the check. Holds no secret value it hands out. */
interface ProductionFacts {
  readonly cookieSecure: boolean;
  /** Why `secret` fails, or null. */
  readonly secretProblem: string | null;
  /** Why `previousSecret` fails, or null. */
  readonly previousSecretProblem: string | null;
  /** Whether `candidate` equals `secret` or a previous secret (compared in constant time). */
  sharesSecret(candidate: Uint8Array): boolean;
  readonly users: Presence;
  readonly sessions: Presence;
  readonly tokens: Presence;
  readonly counters: Presence;
  readonly hasher: Presence;
  readonly mailer: Presence;
  readonly audit: Presence;
  readonly breachCheck: boolean;
}

/**
 * Where `createAuth` keeps the facts on its result, out of enumeration.
 * `Symbol.for`, so a kit loaded from another copy of the package finds them.
 */
const PRODUCTION_FACTS = Symbol.for('@noctcore/auth.productionFacts');

function presence(value: unknown): Presence {
  if (value === undefined || value === null || value === false) return { kind: 'missing' };

  const reason = notForProductionReason(value);

  return reason === undefined ? { kind: 'ok' } : { kind: 'marked', reason };
}

function secretBytes(value: unknown): Uint8Array | null {
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (isBytes(value)) return value;

  return null;
}

/** The facts of a config, read without throwing: a broken value becomes a problem to report. */
interface ConfigLike {
  readonly stores?: {
    readonly users?: unknown;
    readonly sessions?: unknown;
    readonly tokens?: unknown;
    readonly counters?: unknown;
  };
  readonly password?: { readonly hasher?: unknown; readonly breachCheck?: unknown };
  readonly session?: { readonly cookie?: { readonly secure?: unknown } };
  readonly secret?: unknown;
  readonly previousSecret?: unknown;
  readonly mailer?: unknown;
  readonly audit?: unknown;
}

function readSecrets(config: ConfigLike): {
  secretProblem: string | null;
  previousSecretProblem: string | null;
  hexes: string[];
} {
  const hexes: string[] = [];
  const current = secretBytes(config.secret);
  let secretProblem: string | null = null;

  if (config.secret === undefined || config.secret === null) secretProblem = '`secret` is not set';
  else if (current === null) secretProblem = '`secret` is neither a string nor bytes';
  else if (current.byteLength < MIN_SECRET_BYTES)
    secretProblem = `\`secret\` is shorter than ${MIN_SECRET_BYTES} bytes`;

  if (current !== null) hexes.push(encodeHexLowerCase(current));

  const previous = config.previousSecret;

  const list: readonly unknown[] =
    previous === undefined || previous === null
      ? []
      : Array.isArray(previous)
        ? previous
        : [previous];

  const problems: string[] = [];

  // A `for` over the indexes, so an empty slot is read (as undefined) and reported.
  for (let index = 0; index < list.length; index += 1) {
    const name = Array.isArray(previous) ? `\`previousSecret[${index}]\`` : '`previousSecret`';
    const bytes = secretBytes(list[index]);

    if (bytes === null) {
      problems.push(`${name} is neither a string nor bytes`);
      continue;
    }

    if (bytes.byteLength < MIN_SECRET_BYTES)
      problems.push(`${name} is shorter than ${MIN_SECRET_BYTES} bytes`);

    const hex = encodeHexLowerCase(bytes);

    if (hexes.some((other) => secretsEqual(other, hex)))
      problems.push(`${name} repeats \`secret\` or another previous secret`);

    hexes.push(hex);
  }

  return {
    secretProblem,
    previousSecretProblem: problems.length > 0 ? problems.join('; ') : null,
    hexes,
  };
}

function factsOf(config: ConfigLike): ProductionFacts {
  const { secretProblem, previousSecretProblem, hexes } = readSecrets(config);
  const breachCheck: unknown = config.password?.breachCheck;

  return Object.freeze({
    cookieSecure: config.session?.cookie?.secure !== false,
    secretProblem,
    previousSecretProblem,
    sharesSecret: (candidate: Uint8Array) => {
      const hex = encodeHexLowerCase(candidate);

      return hexes.some((other) => secretsEqual(other, hex));
    },
    users: presence(config.stores?.users),
    sessions: presence(config.stores?.sessions),
    tokens: presence(config.stores?.tokens),
    counters: presence(config.stores?.counters),
    hasher: presence(config.password?.hasher),
    mailer: presence(config.mailer),
    audit: presence(config.audit),
    breachCheck: typeof breachCheck === 'function',
  });
}

/** Called by `createAuth`: keeps the facts of its config on the result, for `checkProduction(auth)`. */
export function recordProductionFacts(target: object, config: ConfigLike): void {
  Object.defineProperty(target, PRODUCTION_FACTS, { value: factsOf(config), enumerable: false });
}

function isConfig(source: object): source is ConfigLike {
  return 'stores' in source || ('secret' in source && 'mailer' in source);
}

/** A `createAuth` result (or a kit's stand-in for one) or the config it was made from. */
export type ProductionSource = object;

const finding = (id: ProductionCheckId, message: string): ProductionFinding => ({
  id,
  severity: PRODUCTION_CHECKS[id].severity,
  message,
  docs: productionCheckDocs(id),
});

const LOOPBACK_V4 = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u;

/** Whether an origin names this machine: localhost, a `.localhost` name or a loopback or unspecified address. */
function isLocalOrigin(origin: string): boolean {
  let host: string;

  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    return false;
  }

  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    LOOPBACK_V4.test(host) ||
    host === '0.0.0.0' ||
    host === '[::1]' ||
    host === '[::]'
  );
}

function adapterFindings(options: ProductionCheckOptions): ProductionFinding[] {
  const findings: ProductionFinding[] = [];
  const hops: unknown = options.trustedHops;

  if (hops === undefined || hops === null) {
    findings.push(
      finding(
        'trusted-hops',
        '`trustedHops` is not set: set the number of reverse proxies in front of the app (0 when none) or their addresses',
      ),
    );
  } else if (!(Number.isSafeInteger(hops) && (hops as number) >= 0) && !Array.isArray(hops)) {
    findings.push(
      finding(
        'trusted-hops',
        '`trustedHops` is neither a whole number of proxies nor a list of proxy addresses',
      ),
    );
  }

  const origins = [
    ...(options.csrf?.allowedOrigins ?? []),
    ...(options.csrf?.crossSiteOrigins ?? []),
  ].filter((origin): origin is string => typeof origin === 'string');

  if (origins.length === 0) {
    findings.push(
      finding(
        'csrf-origins',
        '`csrf.allowedOrigins` is empty: list the exact origins your pages are served from',
      ),
    );
  }

  const local = origins.filter(isLocalOrigin);

  if (local.length > 0) {
    findings.push(
      finding(
        'csrf-origins',
        `\`csrf.allowedOrigins\` names a local origin (${local.join(', ')}): list only the origins your users reach`,
      ),
    );
  }

  return findings;
}

function presenceFinding(
  id: ProductionCheckId,
  setting: string,
  value: Presence,
): ProductionFinding | null {
  if (value.kind === 'ok') return null;

  return finding(
    id,
    value.kind === 'missing'
      ? `\`${setting}\` is not set`
      : `\`${setting}\` is not for production (${value.reason}): use a durable implementation`,
  );
}

function coreFindings(
  facts: ProductionFacts,
  options: ProductionCheckOptions,
): ProductionFinding[] {
  const findings: (ProductionFinding | null)[] = [
    facts.cookieSecure
      ? null
      : finding(
          'cookie-secure',
          '`session.cookie.secure` is false: serve over HTTPS and leave it on',
        ),
    facts.secretProblem === null
      ? null
      : finding('secret', `${facts.secretProblem}: use 32 random bytes or more`),
    facts.previousSecretProblem === null
      ? null
      : finding('previous-secret', facts.previousSecretProblem),
  ];

  const csrfSecrets = options.csrf?.secrets ?? [];

  const shared = Array.from(csrfSecrets).some((value) => {
    const bytes = secretBytes(value);

    return bytes !== null && facts.sharesSecret(bytes);
  });

  if (shared) {
    findings.push(
      finding(
        'secret-distinct',
        'a CSRF secret equals `secret` or a `previousSecret`: give the CSRF layer its own secret',
      ),
    );
  }

  findings.push(
    presenceFinding('user-store', 'stores.users', facts.users),
    presenceFinding('session-store', 'stores.sessions', facts.sessions),
    presenceFinding('token-store', 'stores.tokens', facts.tokens),
    presenceFinding('throttle-store', 'stores.counters', facts.counters),
    presenceFinding('password-hasher', 'password.hasher', facts.hasher),
    presenceFinding('mailer', 'mailer', facts.mailer),
    facts.breachCheck
      ? null
      : finding(
          'breach-check',
          '`password.breachCheck` is off: pass `pwnedPasswords()` so passwords from known breaches are refused',
        ),
    presenceFinding('audit-sink', 'audit', facts.audit),
  );

  return findings.filter((entry): entry is ProductionFinding => entry !== null);
}

/** The facts of a source: recorded by `createAuth`, read from a config, or none for a stand-in. */
function factsFor(source: object): ProductionFacts | null {
  const recorded: unknown = (source as Record<symbol, unknown>)[PRODUCTION_FACTS];

  if (recorded !== undefined) return recorded as ProductionFacts;

  return isConfig(source) ? factsOf(source) : null;
}

const ORDER = Object.keys(PRODUCTION_CHECKS) as ProductionCheckId[];

/**
 * Reports every item of the production checklist it can see, in catalogue
 * order. `source` is a `createAuth(...)` result or the config passed to it;
 * `options` carries what the adapter holds (`trustedHops`, the CSRF
 * settings). Never throws on a bad value: it becomes a finding.
 *
 * A value that is neither (a kit's hand-made stand-in) yields `auth-source`
 * instead of the checks that read the config; the cookie is then judged by
 * its name (`__Host-` exactly when Secure).
 */
export function checkProduction(
  source: ProductionSource,
  options: ProductionCheckOptions = {},
): readonly ProductionFinding[] {
  if (typeof source !== 'object' || source === null)
    throw new AuthConfigError('checkProduction needs the createAuth(...) result or its config');

  const facts = factsFor(source);
  const findings = adapterFindings(options);

  if (facts === null) {
    findings.push(
      finding(
        'auth-source',
        'the value checked is neither a createAuth(...) result nor its config: the secret, store, mailer, breach check and audit checks could not run',
      ),
    );

    const cookieName: unknown = (source as { cookieName?: unknown }).cookieName;

    if (typeof cookieName === 'string' && !cookieName.startsWith('__Host-'))
      findings.push(
        finding(
          'cookie-secure',
          'the session cookie is not `__Host-` prefixed, so it is not Secure',
        ),
      );
  } else {
    findings.push(...coreFindings(facts, options));
  }

  return findings.sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id));
}

/** The boot assertion's options: what `checkProduction` reads, plus what the app accepts. */
export interface ProductionAssertOptions extends ProductionCheckOptions {
  /**
   * Ids of error-level findings the app accepts, one by one, so they do not
   * stop the start. An id that is not a check is refused.
   */
  readonly accept?: readonly ProductionCheckId[] | undefined;
  /** The environment name. Default `process.env.NODE_ENV`; only `production` asserts. */
  readonly nodeEnv?: string | undefined;
}

function readNodeEnv(): string | undefined {
  const host = globalThis as { process?: { env?: Record<string, unknown> } };
  const env: unknown = host.process?.env?.['NODE_ENV'];

  return typeof env === 'string' ? env : undefined;
}

function resolveAccept(accept: unknown): ReadonlySet<ProductionCheckId> {
  if (accept === undefined || accept === null) return new Set();

  if (!Array.isArray(accept))
    throw new AuthConfigError('productionCheck accept must be a list of check ids');

  for (let index = 0; index < accept.length; index += 1) {
    const id: unknown = accept[index];

    if (typeof id !== 'string' || !Object.hasOwn(PRODUCTION_CHECKS, id))
      throw new AuthConfigError(
        `productionCheck accept names no check: ${String(id)} (the ids are ${ORDER.join(', ')})`,
      );
  }

  return new Set(accept as ProductionCheckId[]);
}

/**
 * The opt-in boot assertion. Outside production (`NODE_ENV` is not
 * `production`) it returns the findings and throws nothing. In production it
 * throws an `AuthConfigError` listing every error-level finding whose id is
 * not in `accept`, each with its docs link; otherwise it returns the
 * findings, the accepted ones and the warnings included, for the app to log.
 */
export function assertProductionReady(
  source: ProductionSource,
  options: ProductionAssertOptions = {},
): readonly ProductionFinding[] {
  const accepted = resolveAccept(options.accept);
  const findings = checkProduction(source, options);
  const nodeEnv = 'nodeEnv' in options ? options.nodeEnv : readNodeEnv();

  if (nodeEnv !== 'production') return findings;

  const blocking = findings.filter(
    (entry) => entry.severity === 'error' && !accepted.has(entry.id),
  );

  if (blocking.length > 0) {
    const lines = blocking.map((entry) => `- ${entry.id}: ${entry.message} (${entry.docs})`);

    throw new AuthConfigError(
      [
        'The production check refused to start (NODE_ENV is production):',
        ...lines,
        'Fix each one, or accept it by id in the production check options.',
      ].join('\n'),
    );
  }

  return findings;
}

/**
 * A kit's `productionCheck` option. Left out: in production the findings
 * are logged and the start goes on. `true`, or `{ accept }`: the boot
 * assertion, refusing a production start on an error-level finding not
 * accepted by id. `false`: no check.
 */
export type ProductionCheckSetting =
  boolean | { readonly accept?: readonly ProductionCheckId[] | undefined };

/** What a kit's boot logs findings through: the auth's logger. */
export interface ProductionCheckLogger {
  warn?(message: string, context?: Record<string, unknown>): void;
  error(message: string, context?: Record<string, unknown>): void;
}

/**
 * What the kits call on boot with their `productionCheck` option. Checks
 * the option's shape everywhere (a typo fails in development too), runs
 * only in production, asserts when the option asks for it, and logs every
 * finding that does not stop the start: an error-level one through
 * `logger.error`, a warning through `logger.warn` (or `error` without one).
 */
export function productionCheckOnBoot(
  source: ProductionSource,
  setting: ProductionCheckSetting | undefined,
  options: ProductionCheckOptions & {
    readonly logger: ProductionCheckLogger;
    readonly nodeEnv?: string | undefined;
  },
): readonly ProductionFinding[] {
  const value: unknown = setting;

  if (value === false) return [];

  if (value !== undefined && value !== true && (typeof value !== 'object' || value === null))
    throw new AuthConfigError('productionCheck must be true, false or { accept: [...] }');

  const accept = typeof value === 'object' ? (value as { accept?: unknown }).accept : undefined;

  resolveAccept(accept);

  const nodeEnv = 'nodeEnv' in options ? options.nodeEnv : readNodeEnv();

  if (nodeEnv !== 'production') return [];

  const check = { trustedHops: options.trustedHops, csrf: options.csrf };

  const findings =
    value === undefined
      ? checkProduction(source, check)
      : assertProductionReady(source, {
          ...check,
          accept: accept as readonly ProductionCheckId[] | undefined,
          nodeEnv,
        });

  for (const entry of findings) {
    const log =
      entry.severity === 'warning' && options.logger.warn
        ? options.logger.warn.bind(options.logger)
        : options.logger.error.bind(options.logger);

    log(`Production check ${entry.id}: ${entry.message}`, {
      check: entry.id,
      severity: entry.severity,
      docs: entry.docs,
    });
  }

  return findings;
}
