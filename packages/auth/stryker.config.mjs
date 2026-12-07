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
// - core/background.ts:
//   - L171, L226: `timer.unref?.()` made non-optional (both timers, the task
//     timeout and the flush limit). Node timers always have `unref`; the `?.`
//     is for runtimes whose setTimeout returns a number, which the Node test
//     run cannot reach.
// - crypto/hash.ts:
//   - L58, L61: `crypto?.timingSafeEqual` made non-optional and
//     `catch { return undefined; }` emptied in `findNativeTimingSafeEqual`
//     (both paths still return undefined when `node:crypto` is absent or throws).
// - crypto/random.ts:
//   - L20: the `u` flag on TOKEN_PATTERN. The pattern is ASCII only.
// - flows/email-change.ts:
//   - L113, L257, L306: `'email-change'` mutated to `""` in the three
//     `permanentLockRefusal` calls (`permanentLockRefusal` only compares
//     `door === 'session'`, so any other text takes the email-change door);
//   - L701: `user?.email` made non-optional in `markRetryIfRestored` (inside a
//     `try { ... } catch { return; }`, so a null user throws and returns).
// - http/csrf.ts:
//   - L40: the regex `/[a-z]+/` vs `/[a-z]/` (same result);
//   - L49: `toLowerCase()` turned into `toUpperCase()` on the origin: both sides
//     go through the same fold, so either direction matches the same pairs. The
//     fold itself is needed (a custom scheme keeps its host's case:
//     `new URL('app://APP').host` is 'APP'), and a test pins that;
//   - L61 (4 mutants): the `!origin || origin === 'null'` guard (an absent or
//     'null' origin fails URL parsing anyway);
//   - L98: `input.crossSiteOrigins ?? []` mutated to `["Stryker was here"]`
//     (`verifyRequestOrigin` calls `normalizeOrigin` on each entry; the stand-in
//     fails URL parsing and returns null, which never equals the non-null origin);
//   - L184: the empty-secrets guard (no secret, no match);
//   - L188: the cookie and header presence checks (`secretsEqual` refuses a
//     missing one);
//   - L192 (2 mutants): the `dot <= 0` boundary (`< 0`, `false`; an empty or
//     missing nonce fails NONCE).
// - http/ip.ts:
//   - L115: missing-header fallback `''` mutated to `"Stryker was here!"` in
//     `headerList` (rejected by `forwardedAddress`/`isIp`, so both proxy-list
//     and hop-count paths fall back to `remote`);
//   - L139: `entry.trim()` removed in `forwardedAddress` (`headerList` already
//     trims every entry before calling it);
//   - L146 (2 mutants): `close === -1` turned `false` and `-1` turned `+1` in
//     `forwardedAddress` (when `close === -1`, `rest` equals `value` starting
//     with `'['`, so `rest !== '' && !rest.startsWith(':')` still returns
//     undefined; when `close === 1`, `value.slice(1, 1)` is `''`, which fails
//     `!value.includes(':')` at L153);
//   - L178: `raw ?? []` mutated to `["Stryker was here"]` in `singleAddress`
//     (rejected by `isIp`, returning undefined);
//   - L217 (7 mutants on `peerTrusted`): the 6 mutants on `typeof hops === 'number' ? hops > 0 : ...`
//     are dead code because `peerTrusted` is only read when `typeof hops !== 'number'`
//     (L221 and L226); `remote !== undefined` turned `true` still returns false
//     because `isTrustedAddress` starts with `typeof address !== 'string'`;
//   - L226: `remote === undefined || !peerTrusted` (`remote === undefined` turned
//     `false`; when `remote === undefined`, `peerTrusted` is false, so
//     `!peerTrusted` still returns `remote`);
//   - L238: `client === undefined || !isTrustedAddress(client, hops)`
//     (`client === undefined` turned `false`; `isTrustedAddress(undefined, hops)`
//     returns false, so the loop still breaks);
//   - L244 (2 mutants): `hops <= 0` turned `hops < 0` and `false` (for any
//     `hops <= 0`, `Math.max(0, header.length - hops) >= header.length`, which
//     indexes undefined so L253 returns `remote`);
//   - L263 (no coverage): the `?? ''` after split (split always returns one
//     element);
//   - L266: `groups.length < 3` vs `<= 3` (the extra group is sliced off).
// - plugins/api-keys:
//   - create.ts: L217 (2 no coverage) `= ''` destructuring defaults for `id` and
//     `token` in `createFromGrant` (`GRANT` always captures both groups;
//     noUncheckedIndexedAccess needs them); L231 `data['session'] ?? ''` mutated
//     to `"Stryker was here!"` (`authorizeCreation` always stores `session`, and
//     equivalence holds for stores keyed by string ids where
//     `findActive("Stryker was here!")` finds no session and refuses with
//     `grant_session_ended`); L441 `catch { return undefined; }` emptied in
//     `expiry` (`ttlMs` stays undefined and `undefined > 0` is false);
//   - format.ts: L36 the `u` flag on `keyPattern` (ASCII only);
//   - runtime.ts: L36 `DUMMY_HASH = secretHash('')` string mutated to
//     `"Stryker was here!"` (constant-time stand-in digest only compared when
//     `stored === null`, where `secretMatches` always returns false);
//   - verify.ts: L92 `token === undefined ? null : parseKey(r.pattern, token)`
//     turned `false` (`parseKey` runs the anchored regex on `String(undefined)`
//     `"undefined"`, which never matches and returns null); L143 the `u` flag on
//     the `loose` stray-key regex (ASCII only); L144 (no coverage) `path = ''`
//     default on `(input.url ?? '').split('?')` (split always returns one
//     element); L144 `(input.url ?? '')` mutated to `"Stryker was here!"` (never
//     matches the stray-key regex); L153 `text === null` turned `false` before
//     `loose.exec(text)` (`loose.exec(null)` coerces to `"null"`, which never
//     matches); L174 `stray.secret !== undefined` turned `true` before
//     `secretMatches` (`TextEncoder.encode(undefined)` is 0 bytes so
//     `secretHash(undefined)` equals `sha256Hex('')`, which never matches any
//     stored 256-bit hex secret hash; equivalence holds for stores keyed by
//     string ids).
// - plugins/device-code:
//   - approve.ts: L75 `NO_CODE = '\u0000not-a-user-code'` mutated to `""`
//     (stand-in for constant-work lookup; neither is a valid 9-char user code);
//     L102 `'all'` mutated to `""` in `limit(r, 'approve-site', 'all', ...)`
//     (`'approve-site'` only ever uses one global constant subject, so both keys
//     hit the same single global counter bucket); L188 `if (r.keys && checked.value)`
//     mutated to `||` (`r.keys` is set iff `credential.kind === 'api-key'`,
//     where `grantFor` returns a non-empty string while `checkApprover` returns
//     `ok(null)`, so both sides always share truthiness); L223 `kind: 'denied'`
//     mutated to `""` (holds while `DeviceLogins` is built only inside the
//     library at `device-code/index.ts:120`, where `decide` checks
//     `decision.kind === 'approved'` and writes `'denied'` otherwise); L259
//     `input.secondFactor === undefined` spread guard in `grantFor`
//     (`authorizeCreation` reads `input.secondFactor`, so an explicit undefined
//     matches an omitted key; needed for exactOptionalPropertyTypes);
//   - codes.ts: L30 the `u` flag on `NORMALIZED` (ASCII only);
//   - options.ts: L148 `options.locate !== undefined` guard before `assertFunction`
//     (`assertFunction` already returns early for undefined and null);
//   - poll.ts: L82 `typeof clientId !== 'string'` turned `false` before
//     `!r.settings.clients.has(clientId)` (`clients` is `Map<string, string>`
//     and `Map.prototype.has` uses SameValueZero without coercion, so any
//     non-string returns false);
//   - runtime.ts: L96 `typeof session.id !== 'string'` turned `false` in
//     `liveSession` (equivalence holds for stores keyed by string ids, where
//     `sessions.findActive` returns null for any non-string id);
//   - start.ts: L69 `typeof clientId !== 'string'` turned `false` before
//     `!r.settings.clients.has(clientId)` (same `Map.prototype.has` SameValueZero
//     behaviour as `poll.ts:82`).
// - plugins/oauth:
//   - authorize.ts: L64 `typeof id === 'string'` in `findProvider` (`providers`
//     is a `Map<string, OAuthProvider>`, so `.get` returns undefined for any
//     non-string);
//   - callback.ts: L93 `state === null` turned `false` before
//     `!secretsEqual(state, secrets.state)` (`secretsEqual(null, secrets.state)`
//     encodes `"null"`, while `secrets.state` is a 64-hex token validated by
//     `isTokenShape`, so they can never match);
//   - github.ts: L41 `typeof id !== 'number'` turned `false` before
//     `!Number.isSafeInteger(id)` (`Number.isSafeInteger` is already false for
//     non-numbers) and L53 `primary?.['verified']` made non-optional
//     (`email !== null` short-circuits whenever `primary` is null);
//   - google.ts: L52, L53 `options.scopes === undefined` and
//     `options.cacheTtl === undefined` spread guards (`oidcProvider` treats
//     explicit undefined like omitted; needed for exactOptionalPropertyTypes);
//   - http.ts: L41 `'0'` fallback in `Number(response.headers.get('content-length') ?? '0')`
//     mutated to `""` (`Number('') === Number('0') === 0`) and L76
//     `catch { throw new OAuthError('invalid_json'); }` emptied in `parseJson`
//     (returns undefined, and every caller passes it straight to `asObject` or
//     `asList`, which throw `OAuthError('invalid_json')`);
//   - jwt.ts: L185 `extractable: false` mutated to `true` in `importKey` (the
//     imported `CryptoKey` stays local to `signatureValid`); L195
//     `catch { return false; }` emptied in `signatureValid` (returns undefined,
//     negated with `!` by the caller); L219 `typeof iss === 'string'` turned
//     `true` before `issuerAliases.includes(iss)` (`issuerAliases` holds only
//     strings and `Array.prototype.includes` uses SameValueZero without coercion,
//     so any non-string `iss` returns false); L254 (3 no coverage) `= ''`
//     destructuring defaults for `headerPart`, `payloadPart` and `signaturePart`
//     (`parts.length !== 3` throws first; noUncheckedIndexedAccess needs them);
//     L259 `typeof alg !== 'string'` turned `false` before
//     `!Object.hasOwn(ALGORITHMS, alg) || !input.algorithms.includes(alg)` (even
//     if a non-string like `['RS256']` coerces past `Object.hasOwn`,
//     `input.algorithms` holds only strings and `Array.prototype.includes` uses
//     SameValueZero without coercion, refusing with `id_token_algorithm`);
//   - linking.ts: L194 `catch { return null; }` emptied in `openToken` (`sealed`
//     stays undefined and the next line returns null) and L198
//     `typeof sealed !== 'object'` turned `false` (`JSON.parse` never returns
//     undefined, `sealed === null` is still checked, and property reads on any
//     JSON primitive yield undefined, returning null);
//   - oauth2.ts: L119 `value !== null` turned `true` in `record` (`record(null)`
//     returns null in both branches of the ternary);
//   - oidc.ts: L224 `typeof key === 'object'` turned `true` when filtering JWKS
//     `keys` (non-null JSON primitives have `kty === undefined` and are filtered
//     out by `candidates`);
//   - state.ts: L69 missing-cookie fallback `''` mutated to `"Stryker was here!"`
//     in `readStateCookie` (`"Stryker was here!".split('.')` has length 1 !== 3
//     and fails `isTokenShape`, returning null);
//   - token.ts: L58 `typeof expiresIn === 'number'` turned `true` before
//     `Number.isFinite(expiresIn)` (`Number.isFinite` is already false for
//     non-numbers).
// - plugins/two-factor:
//   - challenge.ts: L227 `userId === null` turned `false` in
//     `if (!proved.replaceImported || userId === null)` (`proved.replaceImported`
//     is only true when a real user's imported recovery code was consumed);
//   - enforcement.ts: L100 `typeof ms === 'number'` turned `true` before
//     `Number.isFinite(ms)` (`Number.isFinite` rejects non-numbers); L107
//     `policy.graceEndsAt !== null` turned `true` before
//     `policy.graceEndsAt > now` (`null > now` coerces to `0 > now`, false for
//     positive timestamps); L303, L392 `if (!user)` turned `false` in
//     `sessionStanding` and `pastGrace` (`enforcement` is wrapped in
//     `viewed(..., () => ({ required: true }))`, where `frozenUser(null)` fails
//     cleanly without calling the app's policy, returning the same
//     `{ state: 'enrollment-only' }` and `none` values);
//   - index.ts: L112-113 (4 mutants) `ttlMs !== undefined && epochTtlMs !== undefined`
//     guards in `assertEpochOutlivesTrustedDevices` (an undefined operand makes
//     the sum or comparison NaN/undefined, which is never greater);
//   - options.ts: L205 `never` returning undefined instead of false (both falsy)
//     and L343 `option !== null` turned `true` in `resolveTrustedDevices`
//     (`typeof null === 'object'`, so the third check already passes null);
//   - proofs.ts: L66 the `'totp'` kind from `parseProof` turned into `""`
//     (anything that is not `'recovery-code'` is checked as a TOTP code); L105
//     `owner !== null` in the recovery-code subject turned `true` (without a
//     factor the delete runs under a null id, which finds nothing, as
//     `NO_SUCH_USER_ID` does); L109 `code !== null` turned `true` (the HMAC of
//     an empty code is never stored).
// - session/legacy-sessions.ts:
//   - L127: `typeof value === 'number'` turned `true` before
//     `Number.isFinite(value)` in `isTime` (`Number.isFinite` already returns
//     false for non-numbers).
// - session/session-manager.ts:
//   - L132: `this.maxPerUser === null ? [] : ...` mutated to
//     `["Stryker was here"]` (`evictOverCap` returns immediately when
//     `maxPerUser === null` without reading `before`);
//   - L372 (2 mutants), L606: `s.id !== self.id` turned `true` and
//     `olderFirst(s, self) < 0` mutated to `<= 0` in `evictOverCap`, plus
//     `a.id < b.id` mutated to `<=` in `olderFirst` (ids are unique, `before` is
//     read before `self` is created, `olderFirst(self, self)` returns 1, and
//     `olderFirst` is never 0 for distinct sessions);
//   - L515: `stored.epoch < current` mutated to `<=` in `epochDrift`
//     (`stored.epoch === current` already returned null on the line before).
// - throttle/device-token.ts:
//   - L68 (4 no coverage): the `= ''` defaults when destructuring the match.
//     Every group always matches; noUncheckedIndexedAccess needs them.
// - throttle/rules.ts:
//   - L205: `rule !== null` turned `true` in `windowRule`
//     (`typeof null === 'object'`, so `typeof rule !== 'object'` already passes
//     null).
// - throttle/throttle.ts:
//   - L214 (2 mutants), L664 (2 mutants): `lock.count > 0` (`true`, `>= 0`) in
//     `gateLogin` and `lockState`. A lock counter only exists after an increment
//     (count >= 1) and is deleted to unlock, so `lock !== null` decides;
//   - L493, L499: `return { permanent: false }` mutated to `{}` in
//     `countTowardPermanent` (private helper; callers only check truthiness of
//     `.permanent` and `.newLock`, where undefined equals false);
//   - L582 (2 mutants): `owed.count <= 0` (`false`, `< 0`) in `refundSuccess`
//     (`owed` is only incremented from 1 and reset, never decremented; even at 0,
//     `claim.count` starts at 1 > 0 and backs out).
// - tokens/one-time-tokens.ts:
//   - L193: the `'000000'` stand-in code. It only keeps the HMAC work the same
//     for malformed input; the result is decided afterwards;
//   - L198: `this.keys.slice(1)` mutated to `this.keys` in `verifyCode` (without
//     the slice the current key is hashed twice; the match result is the same);
//   - `extendLink`: the `isTokenShape` guard (a value of another shape hashes to
//     a row that does not exist, so nothing changes) and `>=` vs `>` on the
//     expiry (moving a link to the expiry it already has writes the same row).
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
