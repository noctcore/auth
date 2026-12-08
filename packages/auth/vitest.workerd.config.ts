import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

// The suite on Cloudflare workerd, through the Cloudflare vitest plugin, against
// the in-memory stores. It is the same files `vitest.config.ts` runs, minus the
// ones that need something workerd has no equivalent of:
//
// - tests/lint: ESLint's RuleTester, a Node tool for building the rules;
// - tests/primitives/password and tests/flows/startup-option-checks: they load
//   the native Argon2 module, which has no workerd build (@noctcore/auth/argon2
//   needs a runtime that loads native addons: Node, Bun and Deno do; a worker
//   supplies its own PasswordHasher);
// - tests/attacks/index: reads the repository's files to check the attack index.
//
// Two tests inside included files skip themselves on workerd for the same kind
// of reason (`hasLocalFilesAndSockets` in tests/runtimes/runtime.ts).
//
// `fetch_redirect_error` is the compatibility flag that lets `fetch` accept
// `redirect: 'error'`, which the OAuth plugin's HTTP client sends on every call
// to refuse a redirecting provider. Without it a worker's fetch throws on that
// option, the plugin reports `unreachable`, and no provider call succeeds. It
// is a requirement for the OAuth plugin on Workers (see the runtime support page).
export default defineConfig({
  plugins: [
    cloudflareTest({
      main: './tests/runtimes/worker.ts',
      miniflare: {
        compatibilityDate: '2026-08-01',
        compatibilityFlags: ['nodejs_compat', 'fetch_redirect_error'],
      },
    }),
  ],
  test: {
    include: ['tests/**/*.test.ts'],
    exclude: [
      'tests/**/*.int.test.ts',
      'tests/lint/**',
      'tests/primitives/password.test.ts',
      'tests/flows/startup-option-checks.test.ts',
      'tests/attacks/index.test.ts',
    ],
    env: { AUTH_EXPECT_RUNTIME: 'workerd' },
  },
});
