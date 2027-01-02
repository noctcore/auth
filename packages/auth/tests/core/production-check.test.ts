// The production readiness check: each item of the "Going to production"
// page that can be read at run time is pinned here by a configuration that
// passes every other check and fails only that one, through the config and,
// where createAuth accepts the value, through the createAuth result. A
// removed check leaves its case with no finding, so the case fails. The boot
// assertion throws only in production, on error-level findings the app did
// not accept by id, and no message carries a secret value.
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AuthConfigError,
  assertProductionReady,
  checkProduction,
  createAuth,
  markNotForProduction,
  NOT_FOR_PRODUCTION,
  notForProductionReason,
  PRODUCTION_CHECKS,
  productionCheckDocs,
  productionCheckOnBoot,
  silentLogger,
  type AuthConfig,
  type AuthPlugin,
  type AuthUser,
  type BreachChecker,
  type Logger,
  type ProductionCheckId,
  type ProductionCheckOptions,
} from '../../src';
import {
  MemoryApiKeyStore,
  MemoryInvitationStore,
  MemoryMembershipStore,
  MemoryProviderAccountStore,
  MemoryTwoFactorStore,
  memoryStores,
  plainHasher,
  recordingAudit,
  recordingMailer,
} from '../../src/testing';
import { apiKeys, NO_DISABLED_ACCOUNTS } from '../../src/plugins/api-keys';
import { aesGcmCipher } from '../../src/cipher/aes-gcm';
import { secretFingerprint } from '../../src/core/production-check';
import { hmacSha256Hex } from '../../src/crypto/hash';
import { sha256 } from '@oslojs/crypto/sha2';
import { decodeHex, encodeHexLowerCase } from '@oslojs/encoding';
import { deviceCode } from '../../src/plugins/device-code';
import { invitations } from '../../src/plugins/invitations';
import { membership } from '../../src/plugins/membership';
import { github, oauth } from '../../src/plugins/oauth';
import { twoFactor } from '../../src/plugins/two-factor';

const SECRET = 'the-current-server-secret-of-32-bytes-or-more';
const PREVIOUS = 'the-previous-server-secret-of-32-bytes-or-more';
const CSRF = 'the-csrf-only-secret-that-is-32-bytes-or-more';

type Config = AuthConfig<AuthUser, unknown, readonly AuthPlugin[]>;

/** A copy of a store that does not carry the not-for-production marker: a stand-in for a durable one. */
function durable<T extends object>(store: T): T {
  const copy = Object.create(store) as T;

  Object.defineProperty(copy, NOT_FOR_PRODUCTION, { value: undefined });

  return copy;
}

const breachCheck: BreachChecker = async () => ({ status: 'ok', breached: false }) as never;

/** A config that passes every check. */
function readyConfig(): Config {
  const memory = memoryStores();

  return {
    allowTestHelpers: true,
    stores: {
      users: durable(memory.users),
      sessions: durable(memory.sessions),
      tokens: durable(memory.tokens),
      counters: durable(memory.counters),
    },
    password: {
      hasher: { hash: async () => 'h', verify: async () => false, needsRehash: () => false },
      breachCheck,
    },
    secret: SECRET,
    previousSecret: PREVIOUS,
    urls: { resetPassword: (token) => `https://app.example/reset#${token}` },
    mailer: { send: async () => undefined },
    audit: { emit: async () => undefined },
  };
}

const ready: ProductionCheckOptions = {
  trustedHops: 1,
  csrf: { allowedOrigins: ['https://app.example'], secrets: [CSRF] },
};

const ids = (findings: readonly { id: ProductionCheckId }[]) => findings.map((f) => f.id);

/** A change to the ready config (or the adapter options) that fails exactly one check. */
interface Case {
  readonly id: ProductionCheckId;
  readonly name: string;
  readonly config?: (config: Config) => Config;
  readonly options?: ProductionCheckOptions;
  /** createAuth accepts the changed config, so the check is pinned through the result too. */
  readonly viaAuth: boolean;
}

const memory = memoryStores();

const cases: readonly Case[] = [
  {
    id: 'cookie-secure',
    name: 'the session cookie is not Secure',
    config: (c) => ({ ...c, session: { cookie: { secure: false } } }),
    viaAuth: true,
  },
  {
    id: 'trusted-hops',
    name: 'trustedHops is not set',
    options: { csrf: ready.csrf },
    viaAuth: true,
  },
  {
    id: 'trusted-hops',
    name: 'trustedHops is neither a count nor a list',
    options: { ...ready, trustedHops: 'two' as never },
    viaAuth: true,
  },
  {
    id: 'trusted-hops',
    name: 'trustedHops is a negative count',
    options: { ...ready, trustedHops: -1 },
    viaAuth: true,
  },
  {
    id: 'csrf-origins',
    name: 'no allowed origin',
    options: { trustedHops: 0, csrf: { secrets: [CSRF] } },
    viaAuth: true,
  },
  {
    id: 'csrf-origins',
    name: 'an empty origin allowlist',
    options: { ...ready, csrf: { allowedOrigins: [], secrets: [CSRF] } },
    viaAuth: true,
  },
  ...[
    'http://localhost:3000',
    'http://app.localhost',
    'http://127.0.0.1:8080',
    'http://[::1]:3000',
    'http://0.0.0.0',
    'http://[::]',
    'http://localhost.:3000',
    'http://app.localhost.',
    'http://LOCALHOST',
    'http://[::ffff:7f00:1]',
    'http://[::ffff:127.0.0.1]:3000',
    'http://127.1',
    'http://0x7f.1',
    'http://2130706433',
    'http://[0:0:0:0:0:0:0:1]',
    'http://[::ffff:0.0.0.0]',
  ].map((origin): Case => ({
    id: 'csrf-origins',
    name: `a local origin (${origin})`,
    options: {
      ...ready,
      csrf: { allowedOrigins: ['https://app.example', origin], secrets: [CSRF] },
    },
    viaAuth: true,
  })),
  {
    id: 'csrf-origins',
    name: 'a local cross-site origin',
    options: {
      ...ready,
      csrf: {
        allowedOrigins: ['https://app.example'],
        crossSiteOrigins: ['http://localhost:5173'],
        secrets: [CSRF],
      },
    },
    viaAuth: true,
  },
  {
    id: 'secret',
    name: 'no secret',
    config: (c) => ({ ...c, secret: undefined as never }),
    viaAuth: false,
  },
  {
    id: 'secret',
    name: 'a short secret',
    config: (c) => ({ ...c, secret: 'short-secret' }),
    viaAuth: false,
  },
  {
    id: 'secret',
    name: 'a secret that is neither a string nor bytes',
    config: (c) => ({ ...c, secret: 42 as never }),
    viaAuth: false,
  },
  {
    id: 'previous-secret',
    name: 'a short previous secret',
    config: (c) => ({ ...c, previousSecret: 'short-previous' }),
    viaAuth: false,
  },
  {
    id: 'previous-secret',
    name: 'a previous secret equal to the secret',
    config: (c) => ({ ...c, previousSecret: [PREVIOUS, SECRET] }),
    viaAuth: false,
  },
  {
    id: 'previous-secret',
    name: 'a previous secret that is neither a string nor bytes',
    config: (c) => ({ ...c, previousSecret: [PREVIOUS, 7 as never] }),
    viaAuth: false,
  },
  {
    id: 'previous-secret',
    name: 'an empty slot in the previous secrets',
    // eslint-disable-next-line no-sparse-arrays
    config: (c) => ({ ...c, previousSecret: [PREVIOUS, , CSRF.toUpperCase()] as never }),
    viaAuth: false,
  },
  {
    id: 'secret-distinct',
    name: 'the CSRF secret equals the secret',
    options: { ...ready, csrf: { allowedOrigins: ['https://app.example'], secrets: [SECRET] } },
    viaAuth: true,
  },
  {
    id: 'secret-distinct',
    name: 'a CSRF secret, as bytes, equals a previous secret',
    options: {
      ...ready,
      csrf: {
        allowedOrigins: ['https://app.example'],
        secrets: [CSRF, new TextEncoder().encode(PREVIOUS)],
      },
    },
    viaAuth: true,
  },
  {
    id: 'secret-distinct',
    name: 'CSRF settings given without their secrets',
    options: { ...ready, csrf: { allowedOrigins: ['https://app.example'] } },
    viaAuth: true,
  },
  {
    id: 'secret-distinct',
    name: 'CSRF secrets that are not a list',
    options: {
      ...ready,
      csrf: { allowedOrigins: ['https://app.example'], secrets: CSRF as never },
    },
    viaAuth: true,
  },
  {
    id: 'csrf-origins',
    name: 'an origin allowlist given as one string',
    options: {
      ...ready,
      csrf: { allowedOrigins: 'https://app.example' as never, secrets: [CSRF] },
    },
    viaAuth: true,
  },
  {
    id: 'csrf-origins',
    name: 'an origin allowlist given as a number',
    options: { ...ready, csrf: { allowedOrigins: 7 as never, secrets: [CSRF] } },
    viaAuth: true,
  },
  {
    id: 'csrf-origins',
    name: 'an origin entry that is not a string',
    options: {
      ...ready,
      csrf: { allowedOrigins: ['https://app.example', 7 as never], secrets: [CSRF] },
    },
    viaAuth: true,
  },
  {
    id: 'trusted-hops',
    name: 'a proxy list with an entry that is not an address',
    options: { ...ready, trustedHops: ['10.0.0.0/8', 'not-an-address'] },
    viaAuth: true,
  },
  {
    id: 'trusted-hops',
    name: 'a proxy list with an entry that is not a string',
    options: { ...ready, trustedHops: ['10.0.0.0/8', 7 as never] },
    viaAuth: true,
  },
  {
    id: 'user-store',
    name: 'an in-memory user store',
    config: (c) => ({ ...c, stores: { ...c.stores, users: memory.users } }),
    viaAuth: true,
  },
  {
    id: 'session-store',
    name: 'an in-memory session store',
    config: (c) => ({ ...c, stores: { ...c.stores, sessions: memory.sessions } }),
    viaAuth: true,
  },
  {
    id: 'token-store',
    name: 'an in-memory token store',
    config: (c) => ({ ...c, stores: { ...c.stores, tokens: memory.tokens } }),
    viaAuth: true,
  },
  {
    id: 'throttle-store',
    name: 'an in-memory counter store',
    config: (c) => ({ ...c, stores: { ...c.stores, counters: memory.counters } }),
    viaAuth: true,
  },
  {
    id: 'password-hasher',
    name: 'the plain test hasher',
    config: (c) => ({ ...c, password: { ...c.password, hasher: plainHasher() } }),
    viaAuth: true,
  },
  {
    id: 'mailer',
    name: 'the recording mailer',
    config: (c) => ({ ...c, mailer: recordingMailer() }),
    viaAuth: true,
  },
  {
    id: 'mailer',
    name: 'a console mailer the app marked',
    config: (c) => ({
      ...c,
      mailer: markNotForProduction({ send: async () => undefined }, 'writes mail to stdout'),
    }),
    viaAuth: true,
  },
  {
    id: 'breach-check',
    name: 'the breach check turned off',
    config: (c) => ({ ...c, password: { ...c.password, breachCheck: false } }),
    viaAuth: true,
  },
  {
    id: 'breach-check',
    name: 'the breach check left out',
    config: (c) => ({ ...c, password: { hasher: c.password.hasher } }),
    viaAuth: true,
  },
  {
    id: 'audit-sink',
    name: 'no audit sink',
    config: ({ audit: _audit, ...c }) => c as Config,
    viaAuth: true,
  },
  {
    id: 'audit-sink',
    name: 'the recording audit sink',
    config: (c) => ({ ...c, audit: recordingAudit() }),
    viaAuth: true,
  },
];

describe('checkProduction', () => {
  it('finds nothing in a ready config, or in the createAuth result made from it', () => {
    expect(checkProduction(readyConfig(), ready)).toEqual([]);
    expect(checkProduction(createAuth(readyConfig()), ready)).toEqual([]);
  });

  it('accepts a proxy list and a hop count of 0 as set', () => {
    expect(checkProduction(readyConfig(), { ...ready, trustedHops: 0 })).toEqual([]);
    expect(checkProduction(readyConfig(), { ...ready, trustedHops: ['10.0.0.0/8'] })).toEqual([]);
  });

  it('accepts a desktop shell origin and an origin it cannot parse as not local', () => {
    const csrf = {
      allowedOrigins: ['https://app.example', 'not an origin'],
      crossSiteOrigins: ['app://desktop'],
      secrets: [CSRF],
    };

    expect(checkProduction(readyConfig(), { ...ready, csrf })).toEqual([]);
  });

  it.each(cases)('$id: $name (config)', ({ id, config, options }) => {
    const findings = checkProduction((config ?? ((c) => c))(readyConfig()), options ?? ready);

    expect(ids(findings)).toEqual([id]);

    expect(findings[0]).toMatchObject({
      severity: PRODUCTION_CHECKS[id].severity,
      docs: productionCheckDocs(id),
    });
  });

  it.each(cases.filter((entry) => entry.viaAuth))(
    '$id: $name (createAuth result)',
    ({ id, config, options }) => {
      const auth = createAuth((config ?? ((c) => c))(readyConfig()));

      expect(ids(checkProduction(auth, options ?? ready))).toEqual([id]);
    },
  );

  it('reports a missing store, hasher and mailer in a config as not set', () => {
    const findings = checkProduction(
      { secret: SECRET, mailer: undefined, stores: {} } as never,
      ready,
    );

    expect(ids(findings)).toEqual([
      'user-store',
      'session-store',
      'token-store',
      'throttle-store',
      'password-hasher',
      'mailer',
      'breach-check',
      'audit-sink',
    ]);

    expect(findings[0]?.message).toBe('`stores.users` is not set');
  });

  it('reads a config with a secret and a mailer but no stores as a config', () => {
    expect(ids(checkProduction({ secret: SECRET, mailer: null }, ready))).toContain('mailer');
  });

  it('marks every in-memory store and test double the testing entry ships', () => {
    const stores = memoryStores();

    const doubles: object[] = [
      stores.users,
      stores.sessions,
      stores.tokens,
      stores.counters,
      new MemoryTwoFactorStore(),
      new MemoryProviderAccountStore(),
      new MemoryInvitationStore(),
      new MemoryApiKeyStore(),
      new MemoryMembershipStore(),
      recordingMailer(),
      recordingAudit(),
      plainHasher(),
    ];

    for (const double of doubles) expect(notForProductionReason(double)).toMatch(/\w/u);
  });

  it('reads the marker only as a string, and never off a primitive', () => {
    expect(notForProductionReason(null)).toBeUndefined();
    expect(notForProductionReason('a string')).toBeUndefined();
    expect(notForProductionReason({ [NOT_FOR_PRODUCTION]: 1 })).toBeUndefined();

    expect(
      notForProductionReason(Object.assign(() => undefined, { [NOT_FOR_PRODUCTION]: 'x' })),
    ).toBe('x');

    expect(Object.keys(markNotForProduction({}, 'why'))).toEqual([]);
  });

  it('reports a stand-in for the auth as unchecked, judging its cookie by name', () => {
    expect(ids(checkProduction({ cookieName: '__Host-session' }, ready))).toEqual(['auth-source']);

    expect(ids(checkProduction({ cookieName: 'session' }, ready))).toEqual([
      'auth-source',
      'cookie-secure',
    ]);

    expect(ids(checkProduction({}, ready))).toEqual(['auth-source']);
  });

  it('refuses a value that is not an object', () => {
    expect(() => checkProduction(null as never)).toThrow(AuthConfigError);
  });

  it('reports in catalogue order, adapter and core findings together', () => {
    const findings = checkProduction(
      { ...readyConfig(), audit: undefined, session: { cookie: { secure: false } } },
      {},
    );

    expect(ids(findings)).toEqual([
      'cookie-secure',
      'trusted-hops',
      'csrf-origins',
      'secret-distinct',
      'audit-sink',
    ]);
  });

  it('keeps what createAuth records off the enumerable keys', () => {
    const auth = createAuth(readyConfig());
    const [symbol] = Object.getOwnPropertySymbols(auth);

    expect(symbol).toBeDefined();
    expect(Object.prototype.propertyIsEnumerable.call(auth, symbol as symbol)).toBe(false);
    expect(JSON.stringify(Object.keys(auth))).not.toContain('production');
  });

  it('never puts a secret value in a message', () => {
    const shortSecret = 'short-but-secret-value';
    const shortPrevious = 'short-previous-value';

    const config: Config = {
      ...readyConfig(),
      secret: shortSecret,
      previousSecret: [shortPrevious, shortSecret],
    };

    const options = { ...ready, csrf: { allowedOrigins: [], secrets: [shortSecret] } };
    const findings = checkProduction(config, options);

    expect(ids(findings)).toEqual(
      expect.arrayContaining(['secret', 'previous-secret', 'secret-distinct']),
    );

    let thrown = '';

    try {
      assertProductionReady(config, { ...options, nodeEnv: 'production' });
    } catch (error) {
      thrown = (error as Error).message;
    }

    expect(thrown).toContain('secret-distinct');

    for (const text of [...findings.map((f) => f.message), thrown]) {
      for (const secret of [shortSecret, shortPrevious, SECRET, CSRF])
        expect(text).not.toContain(secret);
    }
  });
});

describe('assertProductionReady', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  const unsafe = () => ({ ...readyConfig(), session: { cookie: { secure: false } } });

  it('only reports outside production', () => {
    expect(ids(assertProductionReady(unsafe(), { ...ready, nodeEnv: 'development' }))).toEqual([
      'cookie-secure',
    ]);
  });

  it('refuses a production start on an error-level finding, naming it and its docs', () => {
    expect(() => assertProductionReady(unsafe(), { ...ready, nodeEnv: 'production' })).toThrow(
      new AuthConfigError(
        [
          'The production check refused to start (NODE_ENV is production):',
          `- cookie-secure: \`session.cookie.secure\` is false: serve over HTTPS and leave it on (${productionCheckDocs('cookie-secure')})`,
          'Fix each one, or accept it by id in the production check options.',
        ].join('\n'),
      ),
    );
  });

  it('starts when every error-level finding is accepted by id, and returns them', () => {
    const findings = assertProductionReady(unsafe(), {
      ...ready,
      nodeEnv: 'production',
      accept: ['cookie-secure'],
    });

    expect(ids(findings)).toEqual(['cookie-secure']);
  });

  it('never stops a start on a warning', () => {
    const config = { ...readyConfig(), audit: undefined };

    expect(ids(assertProductionReady(config, { ...ready, nodeEnv: 'production' }))).toEqual([
      'audit-sink',
    ]);
  });

  it('accepts only the findings named, not the others', () => {
    expect(() =>
      assertProductionReady(unsafe(), {
        trustedHops: 1,
        nodeEnv: 'production',
        accept: ['cookie-secure'],
      }),
    ).toThrow(/- csrf-origins: /u);
  });

  it('refuses an accept list naming no check, or that is not a list', () => {
    expect(() =>
      assertProductionReady(readyConfig(), { ...ready, accept: ['cookie-secur' as never] }),
    ).toThrow(/productionCheck accept names no check: cookie-secur/u);

    expect(() =>
      assertProductionReady(readyConfig(), { ...ready, accept: 'cookie-secure' as never }),
    ).toThrow(/must be a list/u);
  });

  it('reads NODE_ENV when nodeEnv is left out', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(() => assertProductionReady(unsafe(), ready)).toThrow(/cookie-secure/u);

    vi.stubEnv('NODE_ENV', 'test');
    expect(ids(assertProductionReady(unsafe(), ready))).toEqual(['cookie-secure']);
  });

  it('reads no environment where there is no process', () => {
    vi.stubGlobal('process', undefined);

    try {
      expect(ids(assertProductionReady(unsafe(), ready))).toEqual(['cookie-secure']);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('productionCheckOnBoot', () => {
  const logger = () => ({ warn: vi.fn(), error: vi.fn() });

  const mixed = () => ({
    ...readyConfig(),
    audit: undefined,
    session: { cookie: { secure: false } },
  });

  it('logs every finding in production by default and starts', () => {
    const log = logger();

    const findings = productionCheckOnBoot(mixed(), undefined, {
      ...ready,
      logger: log,
      nodeEnv: 'production',
    });

    expect(ids(findings)).toEqual(['cookie-secure', 'audit-sink']);

    expect(log.error).toHaveBeenCalledWith(
      'Production check cookie-secure: `session.cookie.secure` is false: serve over HTTPS and leave it on',
      { check: 'cookie-secure', severity: 'error', docs: productionCheckDocs('cookie-secure') },
    );

    expect(log.warn).toHaveBeenCalledWith(expect.stringContaining('audit-sink'), {
      check: 'audit-sink',
      severity: 'warning',
      docs: productionCheckDocs('audit-sink'),
    });
  });

  it('logs a warning through error when the logger has no warn', () => {
    const error = vi.fn();

    productionCheckOnBoot(mixed(), undefined, {
      ...ready,
      logger: { error },
      nodeEnv: 'production',
    });

    expect(error).toHaveBeenCalledTimes(2);
  });

  it('logs a warning through error when the logger createAuth got has no warn', () => {
    const lines: string[] = [];

    // Plain JavaScript can leave `warn` out.
    const { audit: _none, ...config } = mixed();

    const auth = createAuth({
      allowTestHelpers: true,
      ...config,
      logger: { error: (message: string) => void lines.push(message) } as unknown as Logger,
    });

    const findings = productionCheckOnBoot(auth, undefined, {
      ...ready,
      logger: auth.context.logger,
      nodeEnv: 'production',
    });

    expect(findings.some((finding) => finding.severity === 'warning')).toBe(true);
    expect(lines).toEqual(findings.map(({ id, message }) => `Production check ${id}: ${message}`));
  });

  it('asserts with true or an accept list', () => {
    const options = { ...ready, logger: logger(), nodeEnv: 'production' };

    expect(() => productionCheckOnBoot(mixed(), true, options)).toThrow(/cookie-secure/u);

    expect(ids(productionCheckOnBoot(mixed(), { accept: ['cookie-secure'] }, options))).toEqual([
      'cookie-secure',
      'audit-sink',
    ]);

    expect(() => productionCheckOnBoot(mixed(), {}, options)).toThrow(/cookie-secure/u);
  });

  it('does nothing outside production, or when turned off', () => {
    const log = logger();

    expect(
      productionCheckOnBoot(mixed(), true, { ...ready, logger: log, nodeEnv: 'test' }),
    ).toEqual([]);

    expect(
      productionCheckOnBoot(mixed(), false, { ...ready, logger: log, nodeEnv: 'production' }),
    ).toEqual([]);

    expect(log.error).not.toHaveBeenCalled();
  });

  it('checks the setting in every environment', () => {
    const options = { ...ready, logger: logger(), nodeEnv: 'test' };

    expect(() => productionCheckOnBoot(mixed(), 'true' as never, options)).toThrow(
      'productionCheck must be true, false or { accept: [...] }',
    );

    expect(() => productionCheckOnBoot(mixed(), null as never, options)).toThrow(AuthConfigError);

    expect(() => productionCheckOnBoot(mixed(), { accept: ['nope' as never] }, options)).toThrow(
      /names no check/u,
    );
  });

  it('reads NODE_ENV when nodeEnv is left out', () => {
    vi.stubEnv('NODE_ENV', 'production');

    try {
      expect(() => productionCheckOnBoot(mixed(), true, { ...ready, logger: logger() })).toThrow(
        /cookie-secure/u,
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('the plugin stores', () => {
  const key = Buffer.from(new Uint8Array(32).map((_, i) => i + 1)).toString('base64');
  const tokens = memoryStores().tokens;

  /** Each shipped plugin, built over the store given. */
  const plugins: Record<string, (store: never) => AuthPlugin> = {
    twoFactor: (store) =>
      twoFactor({
        store,
        cipher: aesGcmCipher({ keys: { k1: key }, current: 'k1' }),
        issuer: 'Acme',
      }),
    apiKeys: (store) =>
      apiKeys({
        store,
        prefix: 'acme',
        scopes: ['read'],
        permits: () => true,
        isActive: NO_DISABLED_ACCOUNTS,
      }),
    deviceCode: (store) =>
      deviceCode({
        store,
        verificationUri: 'https://app.example/device',
        clients: { cli: { name: 'Acme CLI' } },
        credential: { kind: 'session' },
      }),
    invitations: (store) =>
      invitations({
        store,
        authorize: () => true,
        onAccept: () => undefined,
        url: (token) => `https://app.example/invite#${token}`,
      }),
    membership: (store) => membership({ store, adminRoles: ['admin'] }),
    oauth: (store) =>
      oauth({
        store,
        providers: [
          github({
            clientId: 'id',
            clientSecret: 'secret',
            redirectUri: 'https://app.example/api/oauth/github/callback',
          }),
        ],
      }),
  };

  const memory: Record<string, () => object> = {
    twoFactor: () => new MemoryTwoFactorStore(),
    apiKeys: () => new MemoryApiKeyStore(),
    deviceCode: () => tokens,
    invitations: () => new MemoryInvitationStore(),
    membership: () => new MemoryMembershipStore(),
    oauth: () => new MemoryProviderAccountStore(),
  };

  it.each(Object.keys(plugins))(
    '%s: reports its in-memory store, and passes a durable one',
    (id) => {
      const make = plugins[id] as (store: never) => AuthPlugin;
      const store = (memory[id] as () => object)();
      const config = (plugin: AuthPlugin): Config => ({ ...readyConfig(), plugins: [plugin] });

      const findings = checkProduction(config(make(store as never)), ready);

      expect(ids(findings)).toEqual(['plugin-store']);

      expect(findings[0]?.message).toMatch(
        new RegExp(`^\`${id}\\.store\` is not for production`, 'u'),
      );

      expect(checkProduction(config(make(durable(store) as never)), ready)).toEqual([]);
    },
  );

  it('reads them from the createAuth result too', () => {
    const plugin = membership({ store: new MemoryMembershipStore(), adminRoles: ['admin'] });

    expect(
      ids(checkProduction(createAuth({ ...readyConfig(), plugins: [plugin] }), ready)),
    ).toEqual(['plugin-store']);
  });

  it('reports a declared store that is missing, and skips what it cannot read', () => {
    const plugins = [
      { id: 'custom', stores: { store: undefined } },
      { id: 'bare' },
      null,
      { id: 'odd', stores: 'store' },
    ];

    const findings = checkProduction({ ...readyConfig(), plugins } as never, ready);

    expect(findings.map((f) => f.message)).toEqual(['`custom.store` is not set']);
    expect(ids(checkProduction({ ...readyConfig(), plugins: 'x' } as never, ready))).toEqual([]);
  });

  it('reports a plugin whose stores cannot be read, and createAuth still builds', () => {
    const hostile = {
      ...membership({ store: durable(new MemoryMembershipStore()), adminRoles: ['admin'] }),
      get stores(): never {
        throw new Error('no stores here');
      },
    };

    const proxied = {
      id: 'proxied',
      stores: new Proxy(
        {},
        {
          ownKeys: () => {
            throw new Error('no keys here');
          },
        },
      ),
    };

    const expected = [
      '`membership.stores` could not be read, so the check cannot tell whether it is for production',
      '`proxied.stores` could not be read, so the check cannot tell whether it is for production',
    ];

    const plugins = [hostile, proxied] as never;

    expect(
      checkProduction({ ...readyConfig(), plugins }, ready).map((f) => [f.id, f.message]),
    ).toEqual(expected.map((message) => ['plugin-store', message]));

    const auth = createAuth({ ...readyConfig(), plugins: [hostile] as never });

    expect(checkProduction(auth, ready).map((f) => f.message)).toEqual([expected[0]]);
  });
});

describe('a value that cannot be read', () => {
  /** A proxy over the target that throws on any symbol read, the marker included. */
  function hostile<T extends object>(target: T): T {
    return new Proxy(target, {
      get(object, key, receiver) {
        if (typeof key === 'symbol') throw new Error('no symbols here');

        return Reflect.get(object, key, receiver) as unknown;
      },
    });
  }

  it('reports a core store whose marker read throws, and createAuth still builds', () => {
    const config = readyConfig();
    const sessions = hostile(durable(memoryStores().sessions));
    const broken: Config = { ...config, stores: { ...config.stores, sessions } };

    const expected = [
      [
        'session-store',
        '`stores.sessions` could not be read, so the check cannot tell whether it is for production',
      ],
    ];

    expect(checkProduction(broken, ready).map((f) => [f.id, f.message])).toEqual(expected);

    const auth = createAuth(broken);

    expect(checkProduction(auth, ready).map((f) => [f.id, f.message])).toEqual(expected);
  });

  it('reports a mailer whose marker read throws', () => {
    const mailer = hostile({ send: async () => undefined });
    const findings = checkProduction({ ...readyConfig(), mailer }, ready);

    expect(findings.map((f) => [f.id, f.severity])).toEqual([['mailer', 'error']]);
  });
});

describe('the secret fingerprint', () => {
  // HMAC hashes a key longer than its 64-byte block, so for such a secret
  // sha256(secret) is the HMAC key itself. The fingerprint must not be it.
  const long = new TextEncoder().encode('s'.repeat(96));

  it('is not sha256 of the secret, and does not work as its HMAC key', () => {
    const stored = secretFingerprint(long);

    expect(stored).not.toBe(encodeHexLowerCase(sha256(long)));
    expect(hmacSha256Hex(decodeHex(stored), 'message')).not.toBe(hmacSha256Hex(long, 'message'));
  });

  it('still finds a long CSRF secret equal to the server secret', () => {
    const secret = 's'.repeat(96);
    const auth = createAuth({ ...readyConfig(), secret });

    expect(
      ids(checkProduction(auth, { ...ready, csrf: { ...ready.csrf, secrets: [secret] } })),
    ).toEqual(['secret-distinct']);
  });
});

describe('the marker', () => {
  it('is an enumerable own property wherever it is set, so a spread keeps it', () => {
    const marked = markNotForProduction({ send: async () => undefined }, 'stdout');
    const store = memoryStores().sessions;

    for (const value of [marked, store]) {
      expect(Object.prototype.propertyIsEnumerable.call(value, NOT_FOR_PRODUCTION)).toBe(true);
      expect(notForProductionReason({ ...value })).toBe(notForProductionReason(value));
    }
  });
});

describe('the environment', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const unsafe = () => ({ ...readyConfig(), session: { cookie: { secure: false } } });

  it('reads NODE_ENV when nodeEnv is given as undefined', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() => assertProductionReady(unsafe(), { ...ready, nodeEnv: undefined })).toThrow(
      /cookie-secure/u,
    );

    expect(() =>
      productionCheckOnBoot(unsafe(), true, { ...ready, logger: silentLogger, nodeEnv: undefined }),
    ).toThrow(/cookie-secure/u);
  });

  it('reads no environment where reading it throws, and does not crash', () => {
    vi.stubGlobal('process', {
      get env(): never {
        throw new Error('NotCapable: requires env access');
      },
    });

    expect(ids(assertProductionReady(unsafe(), ready))).toEqual(['cookie-secure']);
    expect(productionCheckOnBoot(unsafe(), true, { ...ready, logger: silentLogger })).toEqual([]);
  });

  it('says the CSRF secrets were not given, rather than passing silently', () => {
    const [found] = checkProduction(readyConfig(), {
      trustedHops: 0,
      csrf: { allowedOrigins: ['https://app.example'] },
    });

    expect(found?.id).toBe('secret-distinct');
    expect(found?.message).toMatch(/^`csrf\.secrets` was not given/u);
  });

  it('passes an empty CSRF secret list: an app that signs no CSRF token', () => {
    expect(
      checkProduction(readyConfig(), {
        trustedHops: 0,
        csrf: { allowedOrigins: ['https://app.example'], secrets: [] },
      }),
    ).toEqual([]);
  });
});
