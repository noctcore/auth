// Keeps the numbers on seven Learn pages (second factors, email change,
// invitations, API keys, device codes, design choices, erasure and audit trails) tied to the code, the same way
// learn-numbers.test.ts does for the pages it lists: each fact is a phrase the
// page must contain, built from the value the code uses, and once the facts
// are taken out no other digit may be left on the page. The pages must link
// every attack test ATTACKS.md files under them, and the code samples and
// diagram constants they draw from are checked against the source too.
//
// A few facts are the auth guide's own values, not the package's: they are
// written out as literals below and marked as such.
import { DEFAULT_DOOR_LIMITS, TOKEN_BYTES } from '@noctcore/auth';
import { describe, expect, it } from 'bun:test';
import { apiKeyLimits } from '../snippets/learn/api-keys';
import { deviceCodeLimits } from '../snippets/learn/device-code';
import { emailChange, freshAuthAge } from '../snippets/learn/email-change';
import { oauthDefaults } from '../snippets/learn/account-linking';
import { invitationLimits } from '../snippets/learn/invitations';
import { secondFactor } from '../snippets/learn/second-factor';
import {
  attackLinkTests,
  DAY,
  diagram,
  HOUR,
  inUnit,
  MINUTE,
  ms,
  num,
  numberTests,
  only,
  page,
  read,
  readAll,
  source,
  strayLines,
} from './learn-checks';

/** An AttemptRule default in a plugin's options file: `name ?? { limit: 5, window: '15m' }`. */
function ruleDefault(path: string, name: string): { limit: number; window: string } {
  const match = new RegExp(
    `options\\.${name} \\?\\? \\{ limit: (\\d+), window: '(\\w+)' \\}`,
    'u',
  ).exec(source(path));

  expect(match).not.toBeNull();

  return { limit: Number(match?.[1]), window: match?.[2] ?? '' };
}

/** A `const NAME = n * 60_000;` style lifetime, in milliseconds. */
function lifetime(path: string, name: string): number {
  const expr = read(path, new RegExp(`export const ${name} = ([\\d_ *]+);`, 'u'));

  return expr
    .split('*')
    .map((part) => Number(part.trim().replaceAll('_', '')))
    .reduce((a, b) => a * b, 1);
}

// Values from the code ------------------------------------------------------

const TOTP = 'auth/src/plugins/two-factor/totp.ts';
const totpPeriod = num(TOTP, /export const TOTP_PERIOD_SECONDS = (\d+);/u);
const totpDigits = num(TOTP, /export const TOTP_DIGITS = (\d+);/u);
const totpSecretBytes = num(TOTP, /export const TOTP_SECRET_BYTES = (\d+);/u);
const totpDrift = num(TOTP, /export const TOTP_DRIFT_STEPS = (\d+);/u);

const FACTOR_OPTIONS = 'auth/src/plugins/two-factor/options.ts';
const factorAttempts = ruleDefault(FACTOR_OPTIONS, 'attempts');
const factorPerIp = ruleDefault(FACTOR_OPTIONS, 'perIp');
const stepUpWindow = read(FACTOR_OPTIONS, /options\.stepUpWindow,\s*'(\w+)'/u);
const trustedTtl = read(FACTOR_OPTIONS, /option\?\.ttl,\s*'(\w+)'/u);
const trustedMax = num(FACTOR_OPTIONS, /option\?\.maxPerUser \?\? (\d+);/u);
const challengeTtlMs = lifetime(FACTOR_OPTIONS, 'CHALLENGE_TTL_MS');
const challengeCodes = num(FACTOR_OPTIONS, /export const CHALLENGE_MAX_ATTEMPTS = (\d+);/u);
const enrollmentWindow = read(FACTOR_OPTIONS, /options\.enrollmentWindow,\s*'(\w+)'/u);
const enrollmentMaxMs = lifetime(FACTOR_OPTIONS, 'MAX_ENROLLMENT_WINDOW_MS');

const RECOVERY = 'auth/src/plugins/two-factor/recovery-codes.ts';
const recoveryCount = num(RECOVERY, /export const RECOVERY_CODE_COUNT = (\d+);/u);
const recoveryLength = num(RECOVERY, /const RECOVERY_CODE_LENGTH = (\d+);/u);
const recoveryAlphabet = read(RECOVERY, /const ALPHABET = '([0-9a-z]+)';/u).length;
const recoveryBits = recoveryLength * Math.log2(recoveryAlphabet);
/** Guesses per hit against a full set: 2^bits codes, `recoveryCount` of them right. */
const guessesExponent = Math.round(recoveryBits - Math.log2(recoveryCount));

const THROTTLE = 'auth/src/throttle/throttle.ts';
const baseLock = read(THROTTLE, /options\.baseLock,\s*'(\w+)'/u);
const maxLock = read(THROTTLE, /options\.maxLock,\s*'(\w+)'/u);
const deviceMaxAge = read(THROTTLE, /options\.deviceMaxAge,\s*'(\w+)'/u);
const lockFactor = num(THROTTLE, /this\.baseLockMs \* (\d+) \*\* Math\.min/u);
const baseLockMinutes = inUnit(baseLock, MINUTE);

const SETTINGS = 'auth/src/flows/resolve-settings.ts';
const changeTtl = read(SETTINGS, /changeKind === 'code' \? '(\w+)'/u);
const changeDigits = num(SETTINGS, /emailChange\?\.digits \?\? (\d+)/u);
const changeAttempts = num(SETTINGS, /emailChange\?\.maxAttempts \?\? (\d+)/u);
const revertTtl = read(SETTINGS, /emailChange\?\.revertTtl,\s*'(\w+)'/u);
const blockAfterRevert = read(SETTINGS, /emailChange\?\.blockAfterRevert,\s*'(\w+)'/u);
const minRevertMs = lifetime(SETTINGS, 'MIN_REVERT_TTL_MS');
const freshAuthDefault = read(SETTINGS, /freshAuthAge,\s*'(\w+)'/u);
const verifyDigits = Number(readAll(SETTINGS, /\.digits \?\? (\d+)/u, 3));
const verifyAttempts = Number(readAll(SETTINGS, /\.maxAttempts \?\? (\d+)/u, 3));
const changeAddressDoor = DEFAULT_DOOR_LIMITS['email-change-address'];

const INVITE_OPTIONS = 'auth/src/plugins/invitations/options.ts';
const inviteTtl = read(INVITE_OPTIONS, /options\.ttl,\s*'(\w+)'/u);
const inviteMaxTtlMs = lifetime(INVITE_OPTIONS, 'MAX_TTL_MS');
const inviteRecheck = read(INVITE_OPTIONS, /options\.recheckInviter \?\? (\w+)/u);
const inviteWithoutSession = read(INVITE_OPTIONS, /options\.acceptWithoutSession \?\? (\w+);/u);
const invitePerInviter = ruleDefault(INVITE_OPTIONS, 'perInviter');
const invitePerAddress = ruleDefault(INVITE_OPTIONS, 'perAddress');
const invitePerIp = ruleDefault(INVITE_OPTIONS, 'perIp');

const OAUTH_OPTIONS = 'auth/src/plugins/oauth/options.ts';
const oauthStateTtlMs = lifetime('auth/src/plugins/oauth/state.ts', 'STATE_TTL_MS');
const OAUTH_REFRESH = 'auth/src/plugins/oauth/refresh.ts';
const refreshSkewMs = lifetime(OAUTH_REFRESH, 'REFRESH_SKEW_MS');
const claimMarginMs = Number(
  read(OAUTH_REFRESH, /const CLAIM_MARGIN_MS = ([\d_]+);/u).replaceAll('_', ''),
);
const claimTimeouts = read(OAUTH_REFRESH, /const REFRESH_REQUESTS = (\d+);/u);
read(
  OAUTH_REFRESH,
  /return (REFRESH_REQUESTS) \* r\.settings\.httpSettings\.timeoutMs \+ CLAIM_MARGIN_MS;/u,
);
const claimTimes = claimTimeouts === '2' ? 'twice' : `${claimTimeouts} times`;

/** An AttemptRule default the OAuth plugin resolves: `rule('perIp', options.perIp, { limit: 10, window: '1m' })`. */
function oauthRule(name: string): { limit: number; window: string } {
  const match = new RegExp(
    `rule\\('${name}', options\\.${name}, \\{ limit: (\\d+), window: '(\\w+)' \\}\\)`,
    'u',
  ).exec(source(OAUTH_OPTIONS));

  expect(match).not.toBeNull();

  return { limit: Number(match?.[1]), window: match?.[2] ?? '' };
}

const KEY_OPTIONS = 'auth/src/plugins/api-keys/options.ts';
const keyMaxTtl = read(KEY_OPTIONS, /options\.maxTtl,\s*'(\w+)'/u);
const keyLastUsed = read(KEY_OPTIONS, /options\.lastUsedInterval,\s*'(\w+)'/u);
const keyGrantTtl = read(KEY_OPTIONS, /options\.grantTtl,\s*'(\w+)'/u);
const keyGrantMaxMs = lifetime(KEY_OPTIONS, 'MAX_GRANT_TTL_MS');
const keyPerIp = ruleDefault(KEY_OPTIONS, 'perIp');
const keyPerKey = ruleDefault(KEY_OPTIONS, 'perKey');
const keyPerUser = ruleDefault(KEY_OPTIONS, 'perUser');
const keyMaxPerUser = num(KEY_OPTIONS, /options\.maxPerUser \?\? (\d+)/u);
const keyRevokeWith = [...read(KEY_OPTIONS, /export const DEFAULT_REVOKE_WITH_SESSIONS[^=]*= \[([^\]]+)\]/u).matchAll(/'([\w-]+)'/gu)].map(
  (m) => m[1] ?? '',
);
const keyPrefix = /const PREFIX = \/\^\[a-z\]\[a-z0-9\]\{(\d+),(\d+)\}\$\/u;/u.exec(source(KEY_OPTIONS));
const keyIdBytes = num('auth/src/plugins/api-keys/format.ts', /export const KEY_ID_BYTES = (\d+);/u);

const DEVICE_OPTIONS = 'auth/src/plugins/device-code/options.ts';
const DEVICE_CODES = 'auth/src/plugins/device-code/codes.ts';
const deviceTtl = read(DEVICE_OPTIONS, /options\.ttl, '(\w+)'\)/u);
const deviceInterval = read(DEVICE_OPTIONS, /options\.interval, '(\w+)'\)/u);
const deviceMaxTtlMs = lifetime(DEVICE_OPTIONS, 'MAX_TTL_MS');
const deviceSlowStepMs = lifetime(DEVICE_OPTIONS, 'SLOW_DOWN_STEP_MS');
const deviceMaxSlowDowns = num(DEVICE_OPTIONS, /export const MAX_SLOW_DOWNS = (\d+);/u);
const deviceIntervalBounds = /intervalMs < ([\d_]+) \|\| intervalMs > ([\d_]+)/u.exec(source(DEVICE_OPTIONS));
const deviceStarts = ruleDefault(DEVICE_OPTIONS, 'startsPerIp');
const deviceApprovalsUser = ruleDefault(DEVICE_OPTIONS, 'approvalsPerUser');
const deviceApprovalsIp = ruleDefault(DEVICE_OPTIONS, 'approvalsPerIp');
const deviceApprovalsSite = ruleDefault(DEVICE_OPTIONS, 'approvalsSiteWide');
const userCodeAlphabet = read(DEVICE_CODES, /export const USER_CODE_ALPHABET = '(\w+)';/u);
const userCodeLength = num(DEVICE_CODES, /export const USER_CODE_LENGTH = (\d+);/u);
const userCodeBits = userCodeLength * Math.log2(userCodeAlphabet.length);
// The odds the page gives: the most codes a day the site-wide window lets
// anyone compare (every one a guess, at worst), against 1000 logins live at
// every moment.
const deviceSitePerDay = deviceApprovalsSite.limit * (DAY / ms(deviceApprovalsSite.window));
const deviceDayOdds = Math.round(userCodeAlphabet.length ** userCodeLength / (deviceSitePerDay * 1000) / 1000) * 1000;
const deviceYearOdds = Math.round(userCodeAlphabet.length ** userCodeLength / (deviceSitePerDay * 365 * 1000) / 10) * 10;

const ARGON2 = 'auth/src/password/argon2.ts';
const argon2 = /export const DEFAULT_ARGON2ID = \{ memoryCost: ([\d_]+), timeCost: (\d+), parallelism: (\d+) \}/u.exec(
  source(ARGON2),
);
const argon2Mib = Number(argon2?.[1]?.replaceAll('_', '')) / 1024;
const policy = /DEFAULT_PASSWORD_POLICY: PasswordPolicy = \{ minLength: (\d+), maxLength: (\d+) \}/u.exec(
  source('auth/src/password/policy.ts'),
);

const SESSION = 'auth/src/session/session-manager.ts';
const touchInterval = read(SESSION, /options\.touchInterval,\s*'(\w+)'/u);
const idleTimeout = /rememberMe \? '(\w+)' : '(\w+)'/u.exec(source(SESSION))?.[2] ?? '';

// The facts -----------------------------------------------------------------

const PAGES: Record<string, readonly string[]> = {
  'erasure-and-audit-trails': [`a cancel link of ${TOKEN_BYTES * 8} random bits`],
  'second-factors': [
    `RFC 6238 (HMAC-SHA-1, ${totpPeriod}-second steps`,
    `The secret is ${totpSecretBytes * 8} random bits`,
    `${factorAttempts.limit} per ${inUnit(factorAttempts.window, MINUTE)} minutes`,
    `(${baseLockMinutes} minutes, then ${baseLockMinutes * lockFactor}, then ${baseLockMinutes * lockFactor ** 2}, at most an hour)`,
    `${challengeCodes} codes`,
    `(${inUnit(enrollmentWindow, MINUTE)} minutes by default, configurable up to ${enrollmentMaxMs / HOUR} hours)`,
    `Ten codes of ${recoveryBits} bits each`,
    `about 2^${guessesExponent} guesses per hit`,
    `(${inUnit(stepUpWindow, MINUTE)} minutes by default)`,
    `(${inUnit(trustedTtl, DAY)} days by default)`,
    `the ${challengeTtlMs / MINUTE}-minute lifetime and the ${challengeCodes} codes`,
    `from a ${totpSecretBytes * 8}-bit random secret`,
    // The auth guide's own number.
    'throttling after about 5 failures',
    `the codes are ${recoveryBits} random bits`,
  ],
  'email-change': [
    `\`session.freshAuthAge\`, ${inUnit(freshAuthDefault, MINUTE)} minutes by default`,
    `An ${changeDigits}-digit code`,
    `it lives ${inUnit(changeTtl, MINUTE)} minutes`,
    `allows ${changeAttempts} wrong guesses`,
    `The revert link is ${TOKEN_BYTES} random bytes`,
    `valid for ${inUnit(revertTtl, DAY)} days or more`,
    `lost for ${inUnit(blockAfterRevert, DAY)} days`,
    `expires (${inUnit(revertTtl, DAY)} days by default)`,
    `(${changeAddressDoor.limit} an hour from every account)`,
  ],
  invitations: [
    `${TOKEN_BYTES * 8} bits from the CSPRNG`,
    `${TOKEN_BYTES * 8} random bits leave nothing to search`,
    // The release that moved invitations to an unkeyed SHA-256 (released, so it never changes).
    'An invitation created before 0.6 was stored',
    `It expires after ${inUnit(inviteTtl, DAY)} days by default, never more than ${inviteMaxTtlMs / DAY}`,
  ],
  'account-linking': [
    `a state of ${TOKEN_BYTES * 8} random bits`,
    `which lives ${oauthStateTtlMs / MINUTE} minutes`,
    `more than ${refreshSkewMs / 1000} seconds left`,
    `${claimTimes} the HTTP timeout plus ${claimMarginMs / 1000} seconds`,
  ],
  'api-keys': [
    `${Number(keyPrefix?.[1]) + 1} to ${Number(keyPrefix?.[2]) + 1} lowercase letters and digits`,
    `It is ${keyIdBytes} random bytes in hex`,
    `The secret is ${TOKEN_BYTES * 8} random bits from the CSPRNG`,
    `${TOKEN_BYTES * 8} random bits leave nothing to search`,
    `at most ${inUnit(keyMaxTtl, DAY)} days by default`,
    `(${keyPerIp.limit} per ${inUnit(keyPerIp.window, MINUTE)} minutes)`,
    `(${keyPerKey.limit} per ${inUnit(keyPerKey.window, MINUTE)} minutes)`,
    `at most once every ${inUnit(keyLastUsed, MINUTE)} minutes per key`,
    `create ${keyPerUser.limit} per hour and hold ${keyMaxPerUser} at once`,
    `${inUnit(keyGrantTtl, MINUTE)} minutes by default, at most ${keyGrantMaxMs / MINUTE}`,
  ],
  'device-codes': [
    `The device code is ${TOKEN_BYTES * 8} random bits`,
    `${userCodeLength} characters from ${userCodeAlphabet.length} letters and digits`,
    `about ${userCodeBits.toFixed(1)} bits`,
    `${inUnit(deviceTtl, MINUTE)} minutes by default, at most ${deviceMaxTtlMs / MINUTE}`,
    `(${deviceStarts.limit} per ${inUnit(deviceStarts.window, MINUTE)} minutes)`,
    `(${deviceApprovalsUser.limit} per ${inUnit(deviceApprovalsUser.window, MINUTE)} minutes)`,
    `(${deviceApprovalsIp.limit} per ${inUnit(deviceApprovalsIp.window, MINUTE)} minutes)`,
    `(${deviceApprovalsSite.limit} per ${inUnit(deviceApprovalsSite.window, MINUTE)} minutes)`,
    `at most ${deviceSitePerDay.toLocaleString('en-US')} codes a day`,
    `with 1,000 logins live at every moment, about 1 in ${deviceDayOdds.toLocaleString('en-US')}`,
    `about 1 in ${deviceYearOdds} if that is kept up all year`,
    `${ms(deviceInterval) / 1000} seconds by default, whole seconds from ${Number(deviceIntervalBounds?.[1]?.replaceAll('_', '')) / 1000} to ${Number(deviceIntervalBounds?.[2]?.replaceAll('_', '')) / 1000}`,
    `grows by ${deviceSlowStepMs / 1000} seconds`,
  ],
  'design-choices': [
    // The auth guide's own values.
    '16 MiB, t=3, p=1',
    '8 to 10 minimum, 50 to 100 maximum',
    '8 digits; hashing',
    // The package's.
    `${argon2Mib} MiB, t=${argon2?.[2]}, p=${argon2?.[3]}`,
    `${policy?.[1]} minimum, ${policy?.[2]} maximum`,
    `${policy?.[1]} from the production implementation; ${policy?.[2]} fits passphrases`,
    `${verifyDigits} digits, HMAC at rest, ${verifyAttempts} attempts`,
    `with a ${inUnit(maxLock, HOUR)} h cap`,
    `a device cookie (${inUnit(deviceMaxAge, DAY)} days`,
    `fresh authentication (${inUnit(freshAuthDefault, MINUTE)} min)`,
    `Idle timeouts of ${inUnit(idleTimeout, MINUTE)} minutes`,
  ],
};

describe('Learn account page numbers', () => {
  numberTests(PAGES);

  it('catches a checked number reused in a sentence the facts do not cover', () => {
    const slug = 'second-factors';
    const tampered = `${page(slug)}\nA challenge takes 5 codes and lives 10 minutes.\n`;

    expect(strayLines(tampered, PAGES[slug] ?? [])).toEqual([
      'A challenge takes 5 codes and lives 10 minutes.',
    ]);
  });

  it('says in words only what the code says in numbers', () => {
    // "six digits", "One step of drift", "Ten codes", "ten codes", "a million codes, three of them valid".
    expect(totpDigits).toBe(6);
    expect(totpDrift).toBe(1);
    expect(recoveryCount).toBe(10);
    expect(10 ** totpDigits).toBe(1_000_000);
    expect(2 * totpDrift + 1).toBe(3);
    // "at most an hour", "up to an hour at a time", "stall changes to it for an hour".
    expect(ms(maxLock)).toBe(HOUR);
    expect(ms(changeAddressDoor.window)).toBe(HOUR);
    // "at most once a minute".
    expect(ms(touchInterval)).toBe(MINUTE);
    // "create 10 per hour".
    expect(ms(keyPerUser.window)).toBe(HOUR);
    // "the third `slow_down`".
    expect(deviceMaxSlowDowns).toBe(3);
    // "valid for 7 days or more": the default is also the shortest allowed.
    expect(ms(revertTtl)).toBe(minRevertMs);
  });
});

describe('Learn account attack links', () => {
  attackLinkTests(Object.keys(PAGES));
});

describe('Learn account code samples and diagrams', () => {
  it('writes out the two-factor defaults options.ts uses', () => {
    expect([secondFactor.attempts.limit, ms(secondFactor.attempts.window)]).toEqual([
      factorAttempts.limit,
      ms(factorAttempts.window),
    ]);
    expect([secondFactor.perIp.limit, ms(secondFactor.perIp.window)]).toEqual([
      factorPerIp.limit,
      ms(factorPerIp.window),
    ]);
    expect(ms(secondFactor.stepUpWindow)).toBe(ms(stepUpWindow));
    expect(ms(secondFactor.trustedDevices.ttl)).toBe(ms(trustedTtl));
    expect(secondFactor.trustedDevices.maxPerUser).toBe(trustedMax);
  });

  it('draws the login challenge with the lifetime and code count options.ts uses', () => {
    const seam = diagram('SecondFactorSeam');

    expect(ms(only(seam, /const CHALLENGE_TTL = '(\w+)';/u))).toBe(challengeTtlMs);
    expect(Number(only(seam, /const CHALLENGE_CODES = (\d+);/u))).toBe(challengeCodes);
  });

  it('draws the time steps with the period and drift totp.ts uses', () => {
    const steps = diagram('SecondFactorSteps');

    expect(Number(only(steps, /const STEP_SECONDS = (\d+);/u))).toBe(totpPeriod);
    expect(Number(only(steps, /const DRIFT_STEPS = (\d+);/u))).toBe(totpDrift);
  });

  it('writes out the email change defaults resolve-settings.ts uses', () => {
    expect<string>(emailChange.kind).toBe(read(SETTINGS, /config\.emailChange\?\.kind \?\? '(\w+)'/u));
    expect(ms(emailChange.ttl)).toBe(ms(changeTtl));
    expect(emailChange.digits).toBe(changeDigits);
    expect(emailChange.maxAttempts).toBe(changeAttempts);
    expect(ms(emailChange.revertTtl)).toBe(ms(revertTtl));
    expect(ms(emailChange.blockAfterRevert)).toBe(ms(blockAfterRevert));
    expect(ms(freshAuthAge)).toBe(ms(freshAuthDefault));
  });

  it('writes out the invitation defaults options.ts uses', () => {
    expect(ms(invitationLimits.ttl)).toBe(ms(inviteTtl));
    expect(String(invitationLimits.recheckInviter)).toBe(inviteRecheck);
    expect(String(invitationLimits.acceptWithoutSession)).toBe(inviteWithoutSession);

    for (const [mine, theirs] of [
      [invitationLimits.perInviter, invitePerInviter],
      [invitationLimits.perAddress, invitePerAddress],
      [invitationLimits.perIp, invitePerIp],
    ] as const) {
      expect([mine.limit, ms(mine.window)]).toEqual([theirs.limit, ms(theirs.window)]);
    }

    expect(ms(only(diagram('InvitationAccept'), /const MAX_TTL = '(\w+)';/u))).toBe(inviteMaxTtlMs);
  });

  it('writes out the OAuth defaults options.ts uses', () => {
    expect(String(oauthDefaults.autoLink)).toBe(
      read(OAUTH_OPTIONS, /autoLink: options\.autoLink \?\? (\w+),/u),
    );
    expect(oauthDefaults.tokens).toBe(false);
    expect(source(OAUTH_OPTIONS)).toContain('if (tokens === undefined');

    for (const [mine, name] of [
      [oauthDefaults.perIp, 'perIp'],
      [oauthDefaults.perAccount, 'perAccount'],
    ] as const) {
      const theirs = oauthRule(name);

      expect([mine.limit, ms(mine.window)]).toEqual([theirs.limit, ms(theirs.window)]);
    }

    expect(ms(oauthDefaults.http.timeout)).toBe(
      ms(read(OAUTH_OPTIONS, /options\.http\?\.timeout, '(\w+)'\)/u)),
    );
    expect(String(oauthDefaults.http.maxResponseBytes / 1024)).toBe(
      read(OAUTH_OPTIONS, /options\.http\?\.maxResponseBytes \?\? (\d+) \* 1024/u),
    );
  });

  it('writes out the API key defaults options.ts uses', () => {
    expect(ms(apiKeyLimits.maxTtl)).toBe(ms(keyMaxTtl));
    expect(ms(apiKeyLimits.lastUsedInterval)).toBe(ms(keyLastUsed));
    expect(ms(apiKeyLimits.grantTtl)).toBe(ms(keyGrantTtl));
    expect(apiKeyLimits.maxPerUser).toBe(keyMaxPerUser);
    expect<readonly string[]>(apiKeyLimits.revokeWithSessions).toEqual(keyRevokeWith);

    for (const [mine, theirs] of [
      [apiKeyLimits.perIp, keyPerIp],
      [apiKeyLimits.perKey, keyPerKey],
      [apiKeyLimits.perUser, keyPerUser],
    ] as const) {
      expect([mine.limit, ms(mine.window)]).toEqual([theirs.limit, ms(theirs.window)]);
    }
  });

  it('writes out the device-code defaults options.ts uses', () => {
    expect(ms(deviceCodeLimits.ttl)).toBe(ms(deviceTtl));
    expect(ms(deviceCodeLimits.interval)).toBe(ms(deviceInterval));

    for (const [mine, theirs] of [
      [deviceCodeLimits.startsPerIp, deviceStarts],
      [deviceCodeLimits.approvalsPerUser, deviceApprovalsUser],
      [deviceCodeLimits.approvalsPerIp, deviceApprovalsIp],
      [deviceCodeLimits.approvalsSiteWide, deviceApprovalsSite],
    ] as const) {
      expect([mine.limit, ms(mine.window)]).toEqual([theirs.limit, ms(theirs.window)]);
    }
  });

  it('draws the device code from the same random bytes as every other secret token', () => {
    expect(source(DEVICE_CODES)).toContain('return generateToken(random);');
  });
});
