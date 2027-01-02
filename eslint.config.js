// Lints the package sources, their tests, the example app and the repo scripts.
//
// - typescript-eslint's type-checked rules, so a promise nobody awaits (a lost
//   audit write, a session that never got stored) fails lint instead of
//   failing silently in production. Type information comes from each
//   package's tsconfig through `projectService`; never run this with `--cache`,
//   because the cache does not notice when an imported function's type changes.
// - The noctcore plugins that fit a TypeScript library: code quality, async
//   safety, security, observability, contracts, monorepo boundaries, Prisma
//   (the Prisma adapter and the example app only) and the folder layers of the
//   core package.
// - Blank lines between logical steps (`@stylistic/padding-line-between-statements`)
//   so a function reads as a sequence of steps, not a wall of statements.
//   Formatting itself is Prettier's job (`bun run format`).
import js from '@eslint/js';
import architecture from '@noctcore/eslint-plugin-architecture';
import asyncSafety from '@noctcore/eslint-plugin-async-safety';
import codeQuality from '@noctcore/eslint-plugin-code-quality';
import contracts from '@noctcore/eslint-plugin-contracts';
import monorepo from '@noctcore/eslint-plugin-monorepo';
import observability from '@noctcore/eslint-plugin-observability';
import prisma from '@noctcore/eslint-plugin-prisma';
import security from '@noctcore/eslint-plugin-security';
import stylistic from '@stylistic/eslint-plugin';
import tseslint from 'typescript-eslint';

import { exactEmailLookup } from './scripts/eslint/exact-email-lookup.js';
import noSecretComparison from './scripts/eslint/no-secret-comparison.js';
import { noRawSqlVariable } from './scripts/eslint/no-raw-sql-variable.js';

const TS = ['**/*.ts'];
const TESTS = ['**/tests/**/*.ts'];
const SCRIPTS = ['scripts/**/*.ts', '**/*.config.ts', 'examples/**/*.ts'];

// The statement kinds `padding-line-between-statements` treats as one step.
const DECLARATIONS = ['const', 'let', 'var'];
const MULTILINE = [
  'multiline-block-like',
  'multiline-expression',
  'multiline-const',
  'multiline-let',
  'multiline-var',
];

const padding = [
  // A return is the result of the steps above it, so it stands apart.
  { blankLine: 'always', prev: '*', next: 'return' },
  // Declarations are gathered first, then used.
  { blankLine: 'always', prev: DECLARATIONS, next: '*' },
  { blankLine: 'any', prev: DECLARATIONS, next: DECLARATIONS },
  // A guard is set apart from the work around it, but a run of one-line
  // guards (`if (!user) return refuse(...)`) reads as one checklist.
  { blankLine: 'always', prev: '*', next: 'if' },
  { blankLine: 'always', prev: 'if', next: '*' },
  { blankLine: 'any', prev: 'if', next: 'if' },
  // Anything spanning several lines is its own step.
  { blankLine: 'always', prev: '*', next: MULTILINE },
  { blankLine: 'always', prev: MULTILINE, next: '*' },
  { blankLine: 'always', prev: '*', next: ['block-like', 'try', 'for', 'while', 'switch'] },
  { blankLine: 'always', prev: ['block-like', 'try', 'for', 'while', 'switch'], next: '*' },
];

// The core package's folders are layers. Each one names the folders it may
// import from; everything else is banned, so the primitives never grow a
// dependency on the flows that use them, and session, tokens and throttle
// stay independent of one another. `index.ts` and `create-auth.ts` at the top
// are the composition root and may import anything.
const BARREL_IMPORTS = ['..', '../..', '../../..'].map((name) => ({
  name,
  message: 'Import the module itself, not the public barrel.',
}));

const CONSTANT_TIME_IMPORT = {
  name: '@oslojs/crypto/subtle',
  message: 'Compare secrets with hexDigestsEqual or secretsEqual from crypto/hash.ts.',
};

// Addresses are normalised by the policy `email.normalize` picks, through
// `core.normalizeEmail` or `core.parseEmail`. The fixed `standard` function is
// public API only: a flow that imported it would ignore the configured policy.
const FIXED_EMAIL_NORMALIZER = {
  regex: '/shared/email$',
  importNames: ['normalizeEmail'],
  message:
    'Normalise addresses with core.normalizeEmail or core.parseEmail (the configured policy).',
};

const LAYERS = {
  shared: [],
  crypto: ['shared'],
  ports: ['shared', 'crypto'],
  http: ['shared', 'crypto', 'ports'],
  password: ['shared', 'crypto', 'ports'],
  session: ['shared', 'crypto', 'ports'],
  tokens: ['shared', 'crypto', 'ports'],
  throttle: ['shared', 'crypto', 'ports'],
  core: ['shared', 'crypto', 'ports', 'http', 'password', 'session', 'tokens', 'throttle'],
  flows: ['shared', 'crypto', 'ports', 'http', 'password', 'session', 'tokens', 'throttle', 'core'],
  // A plugin sees the core only through its plugin context, like an app's
  // plugin would: never the flows, and never the session, token or throttle
  // modules themselves.
  plugins: ['shared', 'crypto', 'ports', 'http', 'core'],
  // The test kit builds on the stores and primitives, never on the flows.
  testing: ['shared', 'crypto', 'ports', 'password', 'session'],
  // The helpers an app's own end-to-end suite signs in with (`testSession`,
  // `testUser`, the test captcha and identity provider). They drive a
  // `createAuth` result through its flows and the plugins' own, so they sit
  // above every layer, like the public barrel: no layer imports them, and
  // only the testing entry point (src/testing-entry.ts) publishes them.
  'app-testing': [
    'shared',
    'crypto',
    'ports',
    'http',
    'password',
    'session',
    'tokens',
    'throttle',
    'core',
    'flows',
    'plugins',
    'create-auth',
  ],
  // Data only, its own entry point: nothing else imports it, so the core stays small.
  'disposable-domains': [],
  // The shipped SecretCipher, its own entry point (`@noctcore/auth/cipher`):
  // it implements a port and nothing in the core imports it.
  cipher: ['shared', 'crypto', 'ports'],
  // Verifiers for imported password hashes, their own entry point
  // (`@noctcore/auth/legacy-hashes`): they sit behind the hasher contract and
  // nothing in the core imports them.
  'legacy-hashes': ['shared', 'crypto', 'password'],
};

function layerBoundaries() {
  const folders = [...Object.keys(LAYERS), 'create-auth'];
  const bans = Object.fromEntries(
    folders.map((folder) => [
      folder,
      [{ modules: [`**/${folder}`], message: `Only a higher layer may import from ${folder}.` }],
    ]),
  );
  // The public barrel sits above every layer: a module that imports it (or
  // the package by name) would depend on everything and form import cycles.
  bans.barrel = [
    {
      modules: ['**/index', '@noctcore/auth'],
      message: 'Import the module itself, not the public barrel or the package by name.',
    },
  ];

  const layers = Object.entries(LAYERS).map(([folder, allowed]) => ({
    files: [`packages/auth/src/${folder}/**`],
    bans: [...folders.filter((other) => other !== folder && !allowed.includes(other)), 'barrel'],
  }));

  return { bans, layers };
}

export default tseslint.config(
  {
    ignores: [
      '**/dist/**',
      '**/node_modules/**',
      '**/generated/**',
      '**/.next/**',
      'site/**',
      '**/*.d.ts',
    ],
  },
  {
    linterOptions: { reportUnusedDisableDirectives: 'error' },
  },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked.map((config) => ({ ...config, files: TS })),
  {
    files: TS,
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { '@stylistic': stylistic },
    rules: {
      '@typescript-eslint/no-non-null-assertion': 'error',
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/return-await': ['error', 'in-try-catch'],
      '@typescript-eslint/switch-exhaustiveness-check': 'error',
      eqeqeq: ['error', 'always'],
      '@stylistic/padding-line-between-statements': ['error', ...padding],
    },
  },
  { ...codeQuality.configs.strict, files: TS },
  { ...asyncSafety.configs.recommended, files: TS },
  { ...security.configs.recommended, files: TS },
  { ...observability.configs.recommended, files: TS },
  { ...contracts.configs.recommended, files: TS },
  {
    ...monorepo.configs.recommended,
    files: TS,
    rules: {
      ...monorepo.configs.recommended.rules,
      // A consumer, the example app included, may only import what a
      // package's `exports` map publishes.
      'noctcore-monorepo/no-unexported-subpath-import': ['error', { scopes: ['@noctcore'] }],
    },
  },
  {
    ...prisma.configs.recommended,
    files: ['packages/auth-prisma/**/*.ts', 'examples/**/*.ts'],
  },
  {
    // The Postgres session and counter stores, their cleanup and their tests
    // write the library's own tables (AuthSession, AuthSessionEpoch,
    // AuthCounter) with tagged-template raw SQL: guarded single statements and
    // row locks that the model API cannot express. No tenant table is named,
    // every value is a bound parameter, and the *Unsafe variants stay banned.
    files: ['packages/auth-prisma/**/*.ts', 'examples/**/*.ts'],
    rules: {
      'noctcore-prisma/no-raw-sql-outside-allowlist': [
        'error',
        {
          allowIn: [
            '**/prisma/seed.ts',
            '**/*.seed.ts',
            '**/prisma/migrations/**',
            '**/*.isolation.spec.ts',
            'packages/auth-prisma/src/session-store.ts',
            'packages/auth-prisma/src/counter-store.ts',
            'packages/auth-prisma/src/cleanup.ts',
            'packages/auth-prisma/tests/postgres-stores.int.test.ts',
            // Named one by one, so a new attack test needs a reviewed entry here.
            'packages/auth-prisma/tests/attacks/support.ts',
            'packages/auth-prisma/tests/attacks/A118-touching-an-expired-session-on-postgres.test.ts',
            'packages/auth-prisma/tests/attacks/A120-a-counter-without-an-expiry-on-postgres.test.ts',
            'packages/auth-prisma/tests/attacks/A121-cleanup-at-the-expiry-boundary-on-postgres.test.ts',
            'examples/basic/tests/store-bench.ts',
          ],
        },
      ],
    },
  },
  {
    // The Drizzle adapter and its tests build every statement with Drizzle's
    // `sql` template and query builder, so each value is a bound parameter.
    // `sql.raw`, postgres.js's `unsafe`, `execute` with a string and the
    // driver client's `query` splice text in unescaped: only a string literal
    // may reach them, and no fragment is built by hand with `new SQL`
    // (scripts/eslint/no-raw-sql-variable.js, proved by
    // packages/auth-drizzle/tests/lint.test.ts). The site is outside this
    // lint; that test runs the rule over the guide's Drizzle samples instead.
    files: ['packages/auth-drizzle/**/*.ts'],
    rules: { 'no-restricted-syntax': ['error', ...noRawSqlVariable] },
  },
  {
    // Library code never writes to the console: logging goes through the
    // injected Logger so the app decides where it lands and what is redacted.
    files: ['packages/*/src/**/*.ts'],
    rules: { 'no-console': 'error' },
  },
  {
    // Scripts, configs and the example app are the processes that own the
    // environment, so they read it directly.
    files: SCRIPTS,
    rules: { 'noctcore-contracts/no-direct-process-env': 'off' },
  },
  {
    // The property tests' shared parameters read FC_SEED and FC_NUM_RUNS, the
    // knobs the nightly fuzz job turns. A test helper has no config module to
    // go through, and the rule already lets the `*.test.ts` files read it.
    files: ['packages/auth/tests/property/runs.ts'],
    rules: { 'noctcore-contracts/no-direct-process-env': 'off' },
  },
  {
    // Command-line scripts (and the timing benchmark) print for a person
    // reading a terminal, not for a log pipeline, so a sentence with the value
    // in it is the right output.
    files: ['scripts/**/*.ts', 'packages/auth/tests/timing/**/*.ts'],
    rules: { 'noctcore-observability/structured-log-arguments': 'off' },
  },
  {
    // The in-memory stores and fakes implement the Promise-returning store
    // contracts without doing any I/O. They stay `async` so a thrown error
    // reaches the caller as a rejection, exactly like a real adapter.
    files: ['packages/auth/src/testing/**/*.ts', '**/tests/**/*.ts', 'examples/basic/src/main.ts'],
    rules: { '@typescript-eslint/require-await': 'off' },
  },
  {
    files: TESTS,
    rules: {
      // Tests build stores and fakes inline and hand them across as doubles.
      '@typescript-eslint/unbound-method': 'off',
      // Casts in tests pin the exact config and session types a case
      // exercises, even where inference would reach the same type today.
      '@typescript-eslint/no-unnecessary-type-assertion': 'off',
    },
  },
  {
    // The background-task failure log names the task in its message so the
    // alerts apps already match on keep working; moving the label into the
    // fields is a log-format change for a release note, not for a refactor.
    files: ['packages/auth/src/core/background.ts'],
    rules: { 'noctcore-observability/structured-log-arguments': 'off' },
  },
  {
    // These cases predate the test-discipline rules and this change keeps
    // test code as it is. Each one guards an assertion behind the result it
    // just checked (or waits a tick for a background send); rewriting them is
    // tracked as its own change.
    files: [
      'packages/auth/tests/flows/email-verification.test.ts',
      'packages/auth/tests/flows/login.test.ts',
      'packages/auth/tests/flows/password-reset.test.ts',
      'packages/auth/tests/flows/plugins.test.ts',
      'packages/auth/tests/flows/register.test.ts',
    ],
    rules: {
      'noctcore-code-quality/no-conditional-expect': 'off',
      'noctcore-code-quality/no-vacuous-expect': 'off',
      'noctcore-async-safety/no-leaky-race-timeout': 'off',
      // A hook argument the plugin helper does not infer yet.
      '@typescript-eslint/no-unsafe-assignment': 'off',
    },
  },
  {
    // Prisma generates a different delegate type per model, so the adapter
    // accepts any delegate with the methods it calls: these shapes are `any`
    // on purpose, and every row read through them is typed where it lands.
    files: ['packages/auth-prisma/src/delegates.ts'],
    rules: { '@typescript-eslint/no-explicit-any': 'off' },
  },
  {
    // Integration suites talk to a real server, Redis and Postgres by design:
    // the example's e2e client calls the app it started on a local port and
    // asserts on every status, error bodies included.
    files: ['**/*.int.test.ts'],
    rules: {
      'noctcore-code-quality/no-real-network-in-unit-tests': 'off',
      'noctcore-security/no-user-controlled-fetch-url': 'off',
      'noctcore-contracts/fetch-must-check-ok': 'off',
    },
  },
  {
    // The helpers those suites share: the browser-ish client fetches the app
    // it started on a local port (its base URL is a field), and the test clock
    // and the unique test addresses read Date.now() on purpose.
    files: ['examples/basic/tests/support.ts'],
    rules: {
      'noctcore-security/no-user-controlled-fetch-url': 'off',
      'noctcore-code-quality/no-bare-date-now': 'off',
    },
  },
  {
    // The kit sends the browser to GitHub's authorize page, or to the end-to-end
    // stand-in's, through githubAuthorizeUrl: it throws unless the URL the oauth
    // plugin built is exactly that page, and builds the result from a base the
    // function names. The rule stays on; the call is its one trusted origin.
    files: [
      'examples/nextjs-prisma/src/app/account/github/actions.ts',
      'examples/nextjs-drizzle/src/app/account/actions.ts',
    ],
    rules: {
      'noctcore-security/no-user-controlled-redirect': [
        'error',
        { trustedOrigins: ['githubAuthorizeUrl()'] },
      ],
    },
  },
  {
    // The examples answer an OAuth flow with a 302 through one helper that takes
    // the location as a parameter: a path (a checked return path or a literal)
    // or the provider's authorization URL the plugin built. Each helper runs
    // the location through checkedLocation, which throws for anything that is
    // not a path on the site or an http(s) URL without credentials. The rule
    // stays on; that call is its one sanitizer.
    files: [
      'examples/basic/src/http.ts',
      'examples/nestjs-drizzle/src/oauth.controller.ts',
      'examples/nextjs-drizzle/src/lib/redirect.ts',
      'examples/nextjs-prisma/src/app/auth/redirect.ts',
    ],
    rules: {
      'noctcore-security/no-user-controlled-redirect': [
        'error',
        { sanitizers: ['checkedLocation'] },
      ],
    },
  },
  {
    // The proxy sends a browser with no session to the sign-in page. Its Location
    // names the origin the browser itself asked for, which the rule cannot see,
    // so it comes from sameOriginLocation: it sets only the pathname (one leading
    // "/", no backslash, control character or space) and throws if the result
    // leaves the request's origin. The rule stays on; that call is its sanitizer.
    files: ['packages/auth-nextjs/src/proxy.ts'],
    rules: {
      'noctcore-security/no-user-controlled-redirect': [
        'error',
        { sanitizers: ['sameOriginLocation'] },
      ],
    },
  },
  {
    // The Next.js kit's e2e helpers compute the authenticator code for the
    // current time, which is what Date.now() is for there.
    files: ['examples/nextjs-prisma/e2e/support.ts'],
    rules: { 'noctcore-code-quality/no-bare-date-now': 'off' },
  },
  {
    // The kit's command-line script calls the kit's own server, at the origin
    // the person running it sets (APP_ORIGIN, localhost by default).
    files: ['examples/nextjs-prisma/scripts/whoami.ts'],
    rules: { 'noctcore-security/no-user-controlled-fetch-url': 'off' },
  },
  {
    ...architecture.configs.recommended,
    files: ['packages/auth/src/**/*.ts'],
    rules: {
      ...architecture.configs.recommended.rules,
      'noctcore-architecture/no-restricted-imports-layered': ['error', layerBoundaries()],
    },
  },
  {
    // `..` and `../..` name the barrel too. The layered rule matches parent
    // paths, so it cannot ban these without banning every relative import;
    // the core rule matches them exactly. The constant-time primitive is
    // banned here too, so every comparison of a secret goes through
    // crypto/hash.ts (the override below lets that one module import it).
    files: ['packages/auth/src/*/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        { paths: [...BARREL_IMPORTS, CONSTANT_TIME_IMPORT], patterns: [FIXED_EMAIL_NORMALIZER] },
      ],
    },
  },
  {
    // A lookup by address goes through `core.findCredentialByEmail`, which
    // treats a row whose stored address is not exactly the one asked for as
    // not found. Any receiver other than `core` (a store, a destructured
    // `users`, a renamed variable) is refused, as are computed and
    // destructured spellings; scripts/eslint/exact-email-lookup.js lists them.
    files: ['packages/auth/src/*/**/*.ts'],
    ignores: ['packages/auth/src/core/auth-core.ts', 'packages/auth/src/testing/**'],
    rules: { 'no-restricted-syntax': ['error', ...exactEmailLookup] },
  },
  {
    files: ['packages/auth/src/crypto/hash.ts'],
    rules: { 'no-restricted-imports': ['error', { paths: BARREL_IMPORTS }] },
  },
  {
    // A secret compared with `===`, `equals`, `Object.is` or `Buffer.compare`
    // returns at the first byte that differs, so the time it takes leaks how
    // much of a guess was right. scripts/eslint/no-secret-comparison.js says
    // what it catches and what it cannot. crypto/hash.ts is where the
    // constant-time helpers live; the in-memory test stores stand in for a
    // database lookup by key.
    files: ['packages/*/src/**/*.ts'],
    ignores: ['packages/auth/src/crypto/hash.ts', 'packages/auth/src/testing/**'],
    plugins: { local: { rules: { 'no-secret-comparison': noSecretComparison } } },
    rules: { 'local/no-secret-comparison': 'error' },
  },
);
