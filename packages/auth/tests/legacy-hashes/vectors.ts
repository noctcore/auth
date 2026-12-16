// Known-answer vectors for the legacy hash verifiers. None was produced by the
// code under test: each comes from a published document or was written once by
// a reference implementation, as noted per group, and is pinned here.
//
// Reference runs (2026-12-16): PHP 8 `crypt()` (crypt_blowfish), pyca/bcrypt
// 5.1.0, Apache `htpasswd -B`, Python 3 `hashlib` (OpenSSL), passlib 1.9.6,
// Django 6.1.4 (`django.contrib.auth.hashers`), `@phc/pbkdf2` and
// `@better-auth/utils` 0.5.3.

export interface Vector {
  readonly password: string;
  readonly hash: string;
  /** Where the vector comes from. */
  readonly source: string;
}

const PHP = 'PHP crypt() with this salt; pyca/bcrypt checkpw agrees';

export const BCRYPT: readonly Vector[] = [
  // The first four are also crypt_blowfish's own test vectors (wrapper.c).
  {
    password: 'U*U',
    hash: '$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW',
    source: PHP,
  },
  {
    password: 'U*U*',
    hash: '$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK',
    source: PHP,
  },
  {
    password: 'U*U*U',
    hash: '$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a',
    source: PHP,
  },
  {
    password: '',
    hash: '$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy',
    source: PHP,
  },
  {
    password: 'correct horse battery staple',
    hash: '$2b$06$DCq7YPn5Rq63x1Lad4cll.O65k/cU3UPXXCnUxUNTveuZbT7Yfkwa',
    source: PHP,
  },
  {
    password: 'correct horse battery staple',
    hash: '$2y$06$DCq7YPn5Rq63x1Lad4cll.O65k/cU3UPXXCnUxUNTveuZbT7Yfkwa',
    source: PHP,
  },
  {
    password: 'pässwörd \u{1F511}',
    hash: '$2b$04$TL9UQXa/vlTd1ZkxScwlr.hi1kXUx51zvU8M6chQnBLnYibGTG53m',
    source: PHP,
  },
  {
    password: 'a'.repeat(71),
    hash: '$2b$04$TL9UQXa/vlTd1ZkxScwlr.Ap9osLcWTEnh1GZlkHGh66WkRJ7zu2m',
    source: PHP,
  },
  {
    password: 'hunter2 hunter2',
    hash: '$2y$10$yiLmJ8ICdVMdA9ZLhWw9OOC0Lw7aPVTICqbop4KY4vMasA9bUW7o2',
    source: PHP,
  },
  {
    password: 'U*U',
    hash: '$2y$05$dPmm757b9RdvvGHFgrh5/ee.7oskGmL1AL46.0VMdbJZunDcf/kbC',
    source: 'Apache htpasswd -nbB -C 5',
  },
];

/**
 * A password of exactly 72 bytes: bcrypt keys Blowfish with those 72 bytes
 * and no closing NUL, so every longer password that starts with them has the
 * same hash. The verifier must refuse it (and them).
 */
export const BCRYPT_EXACTLY_72 = {
  password: 'a'.repeat(72),
  hash: '$2b$04$TL9UQXa/vlTd1ZkxScwlr.DUYzMz8C4CUxte.i0NLQBGVvhHhKG02',
  source: PHP,
} as const satisfies Vector;

/**
 * crypt_blowfish's test vector for a 98-byte password, which it (and PHP)
 * accepts because only the first 72 bytes count. The verifier must refuse it.
 */
export const BCRYPT_OVER_72 = {
  password:
    '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789chars after 72 are ignored',
  hash: '$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui',
  source: PHP,
} as const satisfies Vector;

/** RFC 7914 section 12, the scrypt core (hex keys). The 1 GiB fourth vector is left out. */
export const SCRYPT_RFC7914 = [
  {
    password: '',
    salt: '',
    cost: 16,
    blockSize: 1,
    parallelism: 1,
    key: '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906',
  },
  {
    password: 'password',
    salt: 'NaCl',
    cost: 1024,
    blockSize: 8,
    parallelism: 16,
    key: 'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
  },
  {
    password: 'pleaseletmein',
    salt: 'SodiumChloride',
    cost: 16384,
    blockSize: 8,
    parallelism: 1,
    key: '7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887',
  },
] as const;

export const SCRYPT: readonly Vector[] = [
  {
    password: 'correct horse',
    hash: '$scrypt$ln=10,r=8,p=1$sBaCsJaytrbWGuO819r7fw$IXWJv7KHxzyEzcq0ag8mDGiI2M7vQnJUxTTvJ7GpJ8w',
    source: 'passlib.hash.scrypt.using(rounds=10, block_size=8, parallelism=1)',
  },
  {
    password: 'x',
    hash: '$scrypt$ln=4,r=1,p=1$vvc+p1TK2VurVQrhHEPIGQ$mmtIuAmKIB1oU0vWUAR0XiQySqQWPAtg7CZ/1jrHGUo',
    source: 'passlib.hash.scrypt.using(rounds=4, block_size=1, parallelism=1)',
  },
  {
    password: 'correct horse',
    hash: 'scrypt$1024$saltsaltsalt22chars123$8$5$yJ4ycgB/i1+BMHS56yDBMsP3cgSpVJAdXFQzOpiVRomZ5mCBm1QQCgtsXMTMlFe47xsfx025g/r9kF0SZiSxhw==',
    source: 'Django ScryptPasswordHasher (work_factor 2**10) encode()',
  },
];

/** `@better-auth/utils/password` hashPassword(), its N 16384, r 16, p 1, 64-byte key, NFKC. */
export const SCRYPT_BETTER_AUTH: readonly Vector[] = [
  {
    password: 'correct horse',
    hash: 'b8fdc94cd47a929bb1119b5ac07e1e19:c68c94a52acc9e959147e4c3f606394df5ec28808045e9b70d927aaf53d33d8f6e72b37cc09219e97a7e90f33e244f13c13b6212a6813f29aa602e228e17ea80',
    source: '@better-auth/utils 0.5.3 hashPassword()',
  },
  {
    // A ligature and a circled digit: NFKC turns them into "fi" and "1".
    password: 'ﬁx me ①',
    hash: 'da9d388e7a8021fced90c07f797af537:9e3b86473f2547bb69b8d8e74ec5824638aa8712c58b6489498fbaf7613b3f0be8eb4e5b090f61642f51ad083f948b4f71e6c270b11699e709f0f363ecf178fa',
    source: '@better-auth/utils 0.5.3 hashPassword()',
  },
];

/** RFC 7914 section 11 (PBKDF2-HMAC-SHA256), and SHA-512 from Python's hashlib.pbkdf2_hmac. */
export const PBKDF2_RAW = [
  {
    digest: 'SHA-256',
    password: 'passwd',
    salt: 'salt',
    iterations: 1,
    key: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
  },
  {
    digest: 'SHA-256',
    password: 'Password',
    salt: 'NaCl',
    iterations: 80_000,
    key: '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
  },
  {
    digest: 'SHA-512',
    password: 'passwd',
    salt: 'salt',
    iterations: 2,
    key: '422a2c609b7e035e154ad40236dc0d73983c6c7a46aa6136466e216b3be22896cf65c59be9216fc659736f14d29a7472862c7c261e8a2dd53cf2a67a73dcd275',
  },
  {
    digest: 'SHA-512',
    password: 'Password',
    salt: 'NaCl',
    iterations: 1000,
    key: '770848fb6d2da0ab075635d163e49e6c000d5238141cc78e70751e4dfd200e55f5a8ac244ed118138dad44855153518a2469925754b0a69a4b8213def142405c',
  },
  {
    digest: 'SHA-512',
    password: 'Password',
    salt: 'NaCl',
    iterations: 150_000,
    key: '07aaa8d907714eada5ae237a7b044e591385144ca4220d508349bc42e506d65a561cb5b5b3d44d5b7744a6388195a9ea9d6a4c7e36c1924c38018e8415d9a28a',
  },
] as const;

/**
 * A Django PBKDF2 hash above 100,000 iterations, the most Cloudflare's
 * deployed Workers take through Web Crypto. Django's format, written with
 * Python's hashlib.pbkdf2_hmac (OpenSSL).
 */
export const PBKDF2_ABOVE_100K = {
  password: 'above the workers cap',
  hash: 'pbkdf2_sha256$150000$runtimeSalt150k$cg2WgxxbiqV22+ynGfflr/DNHz060EVcbz7saaJyNkc=',
  source: 'Python hashlib.pbkdf2_hmac in Django encoding',
} as const satisfies Vector;

export const PBKDF2: readonly Vector[] = [
  {
    password: 'correct horse',
    hash: '$pbkdf2-sha256$1000$kxKCsDaG0JpTihECYEwpRQ$HvESKbvHhUYBKanRyYm65eltO8Ue8BBzIqGAnWn6CxI',
    source: 'passlib.hash.pbkdf2_sha256.using(rounds=1000)',
  },
  {
    password: 'correct horse',
    hash: '$pbkdf2-sha512$1000$VErpPQfAmHMuJQSgdA7B.A$RR2njAcZjHbWRK/SYBm/TM4YR/SY9k6PIHtS4kzCNc2X5DNmvEnkA5mr3Fz9DD0ahWmR8atwfNJz3ZSpBk4bGA',
    source: 'passlib.hash.pbkdf2_sha512.using(rounds=1000)',
  },
  {
    password: 'correct horse',
    hash: '$pbkdf2-sha256$i=1000$Pf8B2yViRlWKJaq9idMldw$TmIuTKX/Plm7xLIWQ0Tptj/V5MoFFP/1npInN0dbjBM',
    source: '@phc/pbkdf2 hash({ iterations: 1000, digest: "sha256" })',
  },
  {
    password: 'correct horse',
    hash: '$pbkdf2-sha512$i=1000$w8ZBwzsku6LK8ka5LQU1jg$04qWfZA/EcM7Em6wEUp56yVwwS9NMtWQcttgcQZEJYif2L1X17sVccneKGhrnXaivnJ+et7beHazmqt1gOyxIg',
    source: '@phc/pbkdf2 hash({ iterations: 1000, digest: "sha512" })',
  },
  {
    password: 'correct horse',
    hash: 'pbkdf2_sha256$1000$saltsaltsalt22chars123$BXQKlCMX18WUXiGi058RR7hNvzp2Qze+UqHInUL6L+k=',
    source: 'Django PBKDF2PasswordHasher encode(iterations=1000)',
  },
  {
    password: 'pässwörd \u{1F511}',
    hash: 'pbkdf2_sha256$1200$Dj4ngoSalt22CharsLong0$sz+U60opyEJ6OUHF8ZUja2IWsrgBI9IlIrdNyeVLe8A=',
    source: 'Django PBKDF2PasswordHasher encode(iterations=1200)',
  },
  {
    password: 'pässwörd',
    hash: 'pbkdf2_sha512$1200$Dj4ngoSalt22CharsLong0$NYRpWMrQC68OaULekyTRFyNJYJY/lw/PpVJWgRIfJMMzkYQ/Thruk6UBHDd7hc4jjUBRAqUq1W5Tmm5whG/uMg==',
    source: 'Django PBKDF2PasswordHasher subclass (algorithm "pbkdf2_sha512", digest sha512)',
  },
];

/** The pepper of the HMAC vectors. */
export const PEPPER = "an old app's pepper";

export const HMAC_PEPPERED = {
  /** bcrypt over hex(HMAC-SHA-256(PEPPER, password)). */
  bcryptHexSha256: {
    password: 'correct horse',
    hash: '$2b$04$TL9UQXa/vlTd1ZkxScwlr.RhumGtrL0p41WpBto1E8B6SNXI4N/Ja',
    source: 'Python hmac.new(pepper, password, sha256).hexdigest() into pyca/bcrypt hashpw',
  },
  /** passlib PBKDF2-SHA256 over base64(HMAC-SHA-512(PEPPER, password)). */
  pbkdf2Base64Sha512: {
    password: 'correct horse',
    hash: '$pbkdf2-sha256$1000$MDEyMzQ1Njc4OWFiY2RlZg$sKDGM6lXSdDV0pEB1kDrF1U87tRxVIzVEgImCwsFaKQ',
    source: 'Python base64(hmac sha512) into passlib pbkdf2_sha256.using(rounds=1000)',
  },
} as const satisfies Record<string, Vector>;
