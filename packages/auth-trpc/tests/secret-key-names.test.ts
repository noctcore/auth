import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { isSecretKey, words } from '../src/secret-queries';

describe('isSecretKey', () => {
  it.each([
    // the secret word alone, any case
    'password',
    'currentPassword',
    'reset_token',
    'OTP-code',
    'pin',
    'secret',
    'totp',
    // plurals
    'passwords',
    'tokens',
    'secrets',
    'recoveryCodes',
    'backupCodes',
    'apiTokens',
    'accessTokens',
    'pins',
    // run together in one lower-case word
    'resettoken',
    'resetToken',
    'otpcode',
    'verificationcode',
    'accesstokens',
    'refreshtoken',
    'csrftoken',
    'newpassword',
    'authcode',
    // api key, in each spelling
    'apiKey',
    'apikey',
    'api_key',
    'api-keys',
    'apiKeys',
    'apikeys',
    // run together behind a lead the camelCase form already flags
    'pincode',
    'pinCode',
    'newpin',
    'oldpin',
    'currentpin',
    'twofactorcode',
    '2facode',
    'hotpcode',
    'hotp',
    'newotp',
    // short password spelling
    'pwd',
    'newPwd',
    'currentpwd',
    // a secret as the last word
    'jwt',
    'accessJwt',
    'refreshjwt',
    'credential',
    'credentials',
    'userCredentials',
    'bearer',
    'authorization',
    // key pairs, two words or one
    'privateKey',
    'private_key',
    'privatekey',
    'privateKeys',
    'accessKey',
    'accessKeyId',
    'secretAccessKey',
    'signingKey',
    'encryptionKey',
  ])('flags %s', (key) => {
    expect(isSecretKey(key)).toBe(true);
  });

  it.each([
    'postcode',
    'zipcode',
    'barcode',
    'qrcode',
    'unicode',
    'opcode',
    'pinned',
    'spin',
    'spinner',
    'tokenizer',
    'secretary',
    'key',
    'sortKey',
    'api',
    'email',
    'name',
    'limit',
    'cursor',
    'description',
    'accessLevel',
    'hotpot',
    '',
    // the new words, as part of a name that is not a secret
    'publicKey',
    'keyboard',
    'monkey',
    'accessLevel',
    'jwtIssuer',
    'jwtAudience',
    'credentialId',
    'credentialType',
    'authorizationUrl',
    'authorizationStatus',
    'newsletter',
    'newspin',
    'currentPage',
    'oldValue',
    'twofactorEnabled',
    'is2faEnabled',
    'hotpotato',
    'cwd',
    // ambiguous, deliberately out (see the changeset)
    'sessionId',
    'pass',
    'passCount',
    'signature',
  ])('does not flag %s', (key) => {
    expect(isSecretKey(key)).toBe(false);
  });
});

// The splitter the linear one replaced: correct, but its second step
// backtracks over every run of capitals, quadratic on a long all-caps key.
function regexWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/gu, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/u)
    .filter((word) => word !== '');
}

const RUNS = { seed: 20_261_122, numRuns: 2_000 };

describe('words', () => {
  it.each([
    ['currentPassword', ['current', 'password']],
    ['reset_token', ['reset', 'token']],
    ['OTP-code', ['otp', 'code']],
    ['OTPCode', ['otp', 'code']],
    ['getHTTPResponse', ['get', 'http', 'response']],
    ['ABC', ['abc']],
    ['a1B', ['a1', 'b']],
    ['', []],
  ])('splits %s', (key, expected) => {
    expect(words(key)).toEqual(expected);
  });

  it('gives the same words as the regex splitter on key-like names', () => {
    const char = fc.constantFrom(...'aAbBcCxXyYzZ019_- .'.split(''));

    fc.assert(
      fc.property(fc.string({ unit: char, maxLength: 40 }), (key) => {
        expect(words(key)).toEqual(regexWords(key));
      }),
      RUNS,
    );
  });

  it('gives the same words as the regex splitter on any string', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'grapheme', maxLength: 40 }), (key) => {
        expect(words(key)).toEqual(regexWords(key));
      }),
      RUNS,
    );
  });

  // The regex splitter took about 0.6 s on 32k capitals and grows with the
  // square of the length. No wall-clock limit here, because a loaded machine
  // decides those: the same call is timed on a key of n and of 4n characters in
  // the same run, and the cost per call must scale roughly with the length.
  // Linear gives a ratio near 4, quadratic 16 or more; the limit sits in between.
  //
  // The clock is the process's CPU time, not the wall clock: when other test
  // files compete for the cores, a run is paused and the wall time grows, but the
  // CPU time it used does not. CPU time ticks coarsely (about 16 ms on Windows),
  // so each sample repeats the call until it has used SAMPLE_MS and divides by the
  // count; a call that is slow on its own is one repeat. The cost is the best of
  // a few samples, which drops what is left (garbage collection, a cold cache).
  // It cannot see a slowdown that is linear (a constant factor), only growth with length.
  const SMALL = 20_000;
  const GROWTH = 4;
  const MAX_RATIO = 10;
  const SAMPLE_MS = 150;
  const SAMPLES = 3;

  const cpuMs = (): number => {
    const { user, system } = process.cpuUsage();

    return (user + system) / 1000;
  };

  const costPerCall = (key: string): number => {
    let best = Infinity;

    for (let sample = 0; sample < SAMPLES; sample++) {
      const started = cpuMs();
      let calls = 0;

      do {
        isSecretKey(key);
        calls++;
      } while (cpuMs() - started < SAMPLE_MS);

      best = Math.min(best, (cpuMs() - started) / calls);
    }

    return best;
  };

  it.each([
    ['all capitals', (n: number) => 'A'.repeat(n)],
    ['run-together lower case', (n: number) => 'a'.repeat(n)],
    ['alternating case', (n: number) => 'aB'.repeat(n / 2)],
    ['capital runs before lower case', (n: number) => 'ABCd'.repeat(n / 4)],
  ])(
    'splits a key of %s in linear time',
    (_name, make) => {
      const small = costPerCall(make(SMALL));
      const large = costPerCall(make(SMALL * GROWTH));

      expect(large / small).toBeLessThan(MAX_RATIO);
    },
    // Each test uses about a second of CPU, which a starved process needs a long wall time to get.
    60_000,
  );
});
