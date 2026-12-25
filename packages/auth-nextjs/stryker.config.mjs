// Mutation testing for the adapter's decisions: the CSRF verdict and its
// binding, the session state and guard, the action and route wrappers, the
// proxy and the option checks. Run with `bun run test:mutation` (the root
// script runs it after the core's); CI runs it weekly and on demand.
//
// `break` sits just under the measured score, so a change that lets mutants
// survive fails the run. Raise it when tests improve; never lower it without
// saying why in the pull request.
//
// Accepted survivors (equivalent mutants: no test can tell them apart):
// - csrf.ts: the `typeof input.token === 'string'` guard. The core refuses a
//   header token that is not a string the same way (no match), so a file in
//   the form field is refused either way.
// - proxy.ts: the `.trim()` after slicing a forwarded cookie's name. Each pair
//   is trimmed first, and a name with a space before its `=` is not a cookie
//   name the core would have handed out.
// - state.ts: the empty `catch` in `windowMilliseconds`. Without it the window
//   is undefined instead of NaN, and `!(undefined > 0)` refuses the same.
// - writers.ts: `i < text.length` turned `<=` in `hasControl` and
//   `hasNonPrintableAscii`. The extra turn reads `charCodeAt(length)`, which is
//   NaN, and NaN fails every comparison in the loop body.
import process from 'node:process';

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: 'vitest',
  // Named explicitly: bun's isolated installs hide the runner from Stryker's plugin discovery.
  plugins: ['@stryker-mutator/vitest-runner'],
  vitest: { configFile: 'vitest.config.ts' },
  coverageAnalysis: 'perTest',
  // In place, not in a sandbox copy: the CSRF parity test imports the shared
  // case table from packages/auth/tests, outside this package. Stryker puts
  // every file back when the run ends or is interrupted.
  inPlace: true,
  mutate: ['src/**/*.ts', '!src/index.ts'],
  reporters: ['clear-text', 'progress', 'html', 'json'],
  htmlReporter: { fileName: 'reports/mutation/index.html' },
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  // Measured 99.42 on 2026-12-25 (850 detected of 855, the five survivors above).
  // The weekly workflow sets MUTATION_SHARD and checks the score against this same `break` in its
  // last job, once every report is in.
  thresholds: { high: 99, low: 90, break: process.env.MUTATION_SHARD ? null : 99 },
  concurrency: 4,
  timeoutMS: 10_000,
};
