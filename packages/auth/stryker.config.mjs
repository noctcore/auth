// Mutation testing for the modules that decide who is signed in.
//
// Stryker changes one operator, condition or literal at a time and reruns the
// tests that cover it; a mutant the suite does not notice "survives". Run with
// `bun run test:mutation` (about two minutes); CI runs it weekly and on demand.
//
// Scope: crypto, tokens, session, throttle, the two-factor plugin and the email
// change flow, plus the CSRF and client IP checks the attack suite leans on, and
// the background task runner (its cap and timeout bound memory when a mailer
// hangs). The rest of http (cookie, turnstile) and
// password are measured from time to time but not gated yet.
//
// `break` sits just under the measured score, so a change that lets mutants
// survive fails the run. Raise it when tests improve; never lower it without
// saying why in the pull request.
//
// Accepted survivors (equivalent mutants: no test can tell them apart):
// - crypto/hash.ts: `crypto?.timingSafeEqual` made non-optional and
//   `catch { return undefined; }` emptied in `findNativeTimingSafeEqual` (both
//   paths still return undefined when `node:crypto` is absent or throws).
// - crypto/random.ts: the `u` flag on TOKEN_PATTERN. The pattern is ASCII only.
// - flows/email-change.ts: `'email-change'` mutated to `""` in the three
//   `permanentLockRefusal` calls (`permanentLockRefusal` only compares
//   `door === 'session'`, so any other text takes the email-change door);
//   `user?.email` made non-optional in `markRetryIfRestored` (inside a
//   `try { ... } catch { return; }`, so a null user throws and returns).
// - throttle/device-token.ts: the `= ''` defaults when destructuring the match
//   (no coverage). Every group always matches; noUncheckedIndexedAccess needs them.
// - throttle/rules.ts: `rule !== null` turned true in `windowRule`
//   (`typeof null === 'object'`, so `typeof rule !== 'object'` already passes null).
// - throttle/throttle.ts:
//   - `lock.count > 0` in `gateLogin` and `lockState`. A lock counter only
//     exists after an increment (count >= 1) and is deleted to unlock, so
//     `lock !== null` decides;
//   - `return { permanent: false }` mutated to `{}` in `countTowardPermanent`
//     (private helper; callers only check truthiness of `.permanent` and
//     `.newLock`, where undefined equals false);
//   - `owed.count <= 0` (`false`, `< 0`) in `refundSuccess` (`owed` is only
//     incremented from 1 and reset, never decremented; even at 0, `claim.count`
//     starts at 1 > 0 and backs out).
// - tokens/one-time-tokens.ts:
//   - the '000000' stand-in code. It only keeps the HMAC work the same for
//     malformed input; the result is decided afterwards;
//   - `this.keys.slice(1)` mutated to `this.keys` in `verifyCode` (without the
//     slice the current key is hashed twice; the match result is the same);
//   - `extendLink`: the `isTokenShape` guard (a value of another shape hashes
//     to a row that does not exist, so nothing changes) and `>=` vs `>` on the
//     expiry (moving a link to the expiry it already has writes the same row).
// - http/csrf.ts:
//   - the regex `/[a-z]+/` vs `/[a-z]/` (same result);
//   - `toLowerCase()` turned into `toUpperCase()` on the origin: both sides go
//     through the same fold, so either direction matches the same pairs.
//     The fold itself is needed (a custom scheme keeps its host's case:
//     `new URL('app://APP').host` is 'APP'), and a test pins that;
//   - the `!origin || origin === 'null'` guard (an absent or 'null' origin
//     fails URL parsing anyway);
//   - the empty-secrets guard (no secret, no match);
//   - the cookie and header presence checks (secretsEqual refuses a missing one);
//   - the `dot <= 0` boundary (an empty or missing nonce fails NONCE).
// - http/ip.ts:
//   - `entry.trim()` removed in `forwardedAddress` (`headerList` already trims
//     every entry before calling it);
//   - `groups.length < 3` vs `<= 3` (the extra group is sliced off);
//   - the `?? ''` after split (split always returns one element).
// - session/legacy-sessions.ts: `typeof value === 'number'` before
//   `Number.isFinite(value)` in `isTime` (`Number.isFinite` already returns
//   false for non-numbers).
// - session/session-manager.ts:
//   - `this.maxPerUser === null ? [] : ...` mutated to `["Stryker was here"]`
//     (`evictOverCap` returns immediately when `maxPerUser === null` without
//     reading `before`);
//   - `s.id !== self.id` turned true and `olderFirst(s, self) < 0` mutated to
//     `<= 0` in `evictOverCap`, plus `a.id < b.id` mutated to `<=` in
//     `olderFirst` (ids are unique, `before` is read before `self` is created,
//     `olderFirst(self, self)` returns 1, and `olderFirst` is never 0 for
//     distinct sessions);
//   - `stored.epoch < current` mutated to `<=` in `epochDrift`
//     (`stored.epoch === current` already returned null on the line before).
// - plugins/api-keys:
//   - create.ts: the `= ''` destructuring defaults for `id` and `token` in
//     `createFromGrant` (no coverage: `GRANT` always captures both groups;
//     noUncheckedIndexedAccess needs them) and `catch { return undefined; }`
//     emptied in `expiry` (`ttlMs` stays undefined and `undefined > 0` is false);
//   - format.ts: the `u` flag on `keyPattern` (ASCII only);
//   - runtime.ts: `DUMMY_HASH = secretHash('')` string mutated to
//     `"Stryker was here!"` (constant-time stand-in digest only compared when
//     `stored === null`, where `secretMatches` always returns false);
//   - verify.ts: the `u` flag on the `loose` stray-key regex (ASCII only), the
//     `path = ''` default on `(input.url ?? '').split('?')` (no coverage: split
//     always returns one element), `(input.url ?? '')` mutated to
//     `"Stryker was here!"` (never matches the stray-key regex), and
//     `text === null` before `loose.exec(text)` (`loose.exec(null)` coerces to
//     `"null"`, which never matches).
// - plugins/device-code:
//   - approve.ts: `NO_CODE = '\u0000not-a-user-code'` mutated to `""` (stand-in
//     for constant-work lookup; neither is a valid 9-char user code),
//     `if (r.keys && checked.value)` mutated to `||` (`r.keys` is set iff
//     `credential.kind === 'api-key'`, where `grantFor` returns a non-empty
//     string while `checkApprover` returns `ok(null)`, so both sides always
//     share truthiness), `kind: 'denied'` mutated to `""` (`DeviceLogins.decide`
//     checks `decision.kind === 'approved'` and writes `'denied'` otherwise),
//     and `input.secondFactor === undefined` spread guard in `grantFor`
//     (`authorizeCreation` reads `input.secondFactor`, so an explicit undefined
//     matches an omitted key; needed for exactOptionalPropertyTypes);
//   - codes.ts: the `u` flag on `NORMALIZED` (ASCII only);
//   - options.ts: `options.locate !== undefined` guard before `assertFunction`
//     (`assertFunction` already returns early for undefined and null).
// - plugins/oauth:
//   - authorize.ts: `typeof id === 'string'` in `findProvider` (`providers` is
//     a `Map<string, OAuthProvider>`, so `.get` returns undefined for any
//     non-string);
//   - github.ts: `typeof id !== 'number'` after `!Number.isSafeInteger(id)`
//     (`Number.isSafeInteger` is already false for non-numbers) and
//     `primary?.['verified']` made non-optional (`email !== null` short-circuits
//     whenever `primary` is null);
//   - google.ts: `options.scopes === undefined` and `options.cacheTtl === undefined`
//     spread guards (`oidcProvider` treats explicit undefined like omitted;
//     needed for exactOptionalPropertyTypes);
//   - http.ts: `'0'` fallback in `Number(response.headers.get('content-length') ?? '0')`
//     mutated to `""` (`Number('') === Number('0') === 0`) and
//     `catch { throw new OAuthError('invalid_json'); }` emptied in `parseJson`
//     (returns undefined, and every caller passes it straight to `asObject` or
//     `asList`, which throw `OAuthError('invalid_json')`);
//   - jwt.ts: the `= ''` destructuring defaults for `headerPart`, `payloadPart`
//     and `signaturePart` (no coverage: `parts.length !== 3` throws first;
//     noUncheckedIndexedAccess needs them), `typeof key[name] === 'string'` in
//     `publicJwk` (WebCrypto `importKey` ignores extraneous fields on RSA keys
//     and rejects invalid required members either way), `extractable: false`
//     mutated to `true` in `importKey` (the imported `CryptoKey` stays local to
//     `signatureValid`), and `catch { return false; }` emptied in `signatureValid`
//     (returns undefined, negated with `!` by the caller);
//   - linking.ts: `catch { return null; }` emptied in `openToken` (`sealed`
//     stays undefined and the next line returns null) and
//     `typeof sealed !== 'object'` turned false (`JSON.parse` never returns
//     undefined, `sealed === null` is still checked, and property reads on any
//     JSON primitive yield undefined, returning null);
//   - oauth2.ts: `value !== null` turned true in `record` (`record(null)`
//     returns null in both branches of the ternary);
//   - oidc.ts: `typeof key === 'object'` turned true when filtering JWKS `keys`
//     (non-null JSON primitives have `kty === undefined` and are filtered out by
//     `candidates`);
//   - token.ts: `typeof expiresIn === 'number'` after `Number.isFinite(expiresIn)`
//     (`Number.isFinite` is already false for non-numbers).
// - plugins/two-factor:
//   - challenge.ts: `userId === null` turned false in
//     `if (!proved.replaceImported || userId === null)` (`proved.replaceImported`
//     is only true when a real user's imported recovery code was consumed);
//   - enforcement.ts: `typeof ms === 'number'` after `Number.isFinite(ms)`
//     (`Number.isFinite` rejects non-numbers), `policy.graceEndsAt !== null`
//     before `policy.graceEndsAt > now` (`null > now` coerces to `0 > now`,
//     false for positive timestamps), and `if (!user)` in `sessionStanding` and
//     `pastGrace` (`enforcement` is wrapped in `viewed(..., () => ({ required: true }))`,
//     where `frozenUser(null)` fails cleanly without calling the app's policy,
//     returning the same `{ state: 'enrollment-only' }` and `none` values);
//   - index.ts: `ttlMs !== undefined && epochTtlMs !== undefined` guards in
//     `assertEpochOutlivesTrustedDevices` (an undefined operand makes the sum or
//     comparison NaN/undefined, which is never greater);
//   - options.ts: `never` returning undefined instead of false (both falsy),
//     `typeof shape !== 'object'` turned false in `resolveStanding` (null
//     already returned via `!isSet(option)` and primitives have
//     `shape.mode === undefined !== 'at-issue'`), and `option !== null` turned
//     true in `resolveTrustedDevices` (`typeof null === 'object'`, so the third
//     check already passes null);
//   - proofs.ts: the 'totp' kind from `parseProof` turned into '' (anything
//     that is not 'recovery-code' is checked as a TOTP code);
//   - proofs.ts: `owner !== null` in the recovery-code subject turned true
//     (without a factor the delete runs under a null id, which finds nothing,
//     as NO_SUCH_USER_ID does) and `code !== null` turned true (the HMAC of an
//     empty code is never stored).
// - core/background.ts: `timer.unref?.()` made non-optional (both timers, the
//   task timeout and the flush limit). Node timers always have `unref`; the
//   `?.` is for runtimes whose setTimeout returns a number, which the Node
//   test run cannot reach.
import process from 'node:process';

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: 'vitest',
  // Named explicitly: bun's isolated installs hide the runner from Stryker's plugin discovery.
  plugins: ['@stryker-mutator/vitest-runner'],
  vitest: { configFile: 'vitest.config.ts' },
  coverageAnalysis: 'perTest',
  mutate: [
    'src/crypto/**/*.ts',
    'src/tokens/**/*.ts',
    'src/session/**/*.ts',
    'src/throttle/**/*.ts',
    'src/plugins/**/*.ts',
    'src/http/csrf.ts',
    'src/http/ip.ts',
    'src/flows/email-change.ts',
    'src/core/background.ts',
  ],
  reporters: ['clear-text', 'progress', 'html', 'json'],
  htmlReporter: { fileName: 'reports/mutation/index.html' },
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  // Measured 98.52 on 2026-11-17, with the two-factor plugin and the email change flow in scope.
  // The weekly workflow runs the core as shards (MUTATION_SHARD is set) and checks the summed score
  // against this same `break` afterwards, so a shard alone is never failed on its own partial score.
  thresholds: { high: 98, low: 90, break: process.env.MUTATION_SHARD ? null : 98 },
  concurrency: 4,
  timeoutMS: 10_000,
  tempDirName: '.stryker-tmp',
  cleanTempDir: 'always',
};
