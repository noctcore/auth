// The HMAC-peppered form: an inner format over an encoded HMAC of the
// password, with known answers made by Python's hmac module and the inner
// format's reference implementation.
import { describe, expect, it } from 'vitest';

import {
  bcryptVerifier,
  hmacPepperVerifier,
  type LegacyHashVerifier,
  pbkdf2Verifier,
} from '../../src/legacy-hashes';
import { AuthConfigError } from '../../src/shared/errors';
import { BCRYPT, HMAC_PEPPERED, PEPPER } from './vectors';

const { bcryptHexSha256, pbkdf2Base64Sha512 } = HMAC_PEPPERED;

const pepperedBcrypt = hmacPepperVerifier({
  key: PEPPER,
  hash: 'SHA-256',
  encoding: 'hex',
  inner: bcryptVerifier(),
});

describe('hmacPepperVerifier: known answers', () => {
  it('verifies bcrypt over hex HMAC-SHA-256, with the key as text', async () => {
    expect(pepperedBcrypt.name).toBe('hmac-sha-256+bcrypt');
    expect(pepperedBcrypt.recognises(bcryptHexSha256.hash)).toBe(true);
    expect(await pepperedBcrypt.verify(bcryptHexSha256.hash, bcryptHexSha256.password)).toBe(true);
    expect(await pepperedBcrypt.verify(bcryptHexSha256.hash, 'correct horse!')).toBe(false);
  });

  it('verifies PBKDF2 over base64 HMAC-SHA-512, with the key as bytes', async () => {
    const verifier = hmacPepperVerifier({
      key: new TextEncoder().encode(PEPPER),
      hash: 'SHA-512',
      encoding: 'base64',
      inner: pbkdf2Verifier(),
    });

    expect(await verifier.verify(pbkdf2Base64Sha512.hash, pbkdf2Base64Sha512.password)).toBe(true);
    expect(await verifier.verify(pbkdf2Base64Sha512.hash, 'correct horse!')).toBe(false);
  });

  it('does not verify without the pepper or with another one', async () => {
    const other = hmacPepperVerifier({
      key: 'another pepper',
      hash: 'SHA-256',
      encoding: 'hex',
      inner: bcryptVerifier(),
    });

    expect(await other.verify(bcryptHexSha256.hash, bcryptHexSha256.password)).toBe(false);

    expect(await bcryptVerifier().verify(bcryptHexSha256.hash, bcryptHexSha256.password)).toBe(
      false,
    );
  });

  it('reads only values with the prefix when one is set, and strips it', async () => {
    const prefixed = hmacPepperVerifier({
      key: PEPPER,
      hash: 'SHA-256',
      encoding: 'hex',
      inner: bcryptVerifier(),
      prefix: 'peppered:',
    });

    const [plain] = BCRYPT as [(typeof BCRYPT)[number]];

    expect(prefixed.recognises(bcryptHexSha256.hash)).toBe(false);
    expect(prefixed.recognises(plain.hash)).toBe(false);
    expect(await prefixed.verify(bcryptHexSha256.hash, bcryptHexSha256.password)).toBe(false);
    expect(prefixed.recognises(`peppered:${bcryptHexSha256.hash}`)).toBe(true);

    expect(
      await prefixed.verify(`peppered:${bcryptHexSha256.hash}`, bcryptHexSha256.password),
    ).toBe(true);
  });
});

describe('hmacPepperVerifier: a misbehaving inner verifier', () => {
  const throwing: LegacyHashVerifier = {
    name: 'throws',
    recognises: () => {
      throw new Error('boom');
    },
    verify: () => Promise.reject(new Error('boom')),
  };

  it('takes a throw from recognises or verify as a refusal', async () => {
    const verifier = hmacPepperVerifier({
      key: PEPPER,
      hash: 'SHA-256',
      encoding: 'hex',
      inner: throwing,
    });

    expect(verifier.recognises('x')).toBe(false);
    expect(await verifier.verify('x', 'pw')).toBe(false);
    expect(await verifier.verify(null as never, 'pw')).toBe(false);
    expect(await verifier.verify('x', null as never)).toBe(false);
  });
});

describe('hmacPepperVerifier: options', () => {
  const base = { key: PEPPER, hash: 'SHA-256', encoding: 'hex', inner: bcryptVerifier() } as const;

  it.each([
    ['no options', null],
    ['an empty key', { ...base, key: '' }],
    ['a key that is a number', { ...base, key: 42 }],
    ['no hash', { ...base, hash: undefined }],
    ['SHA-1', { ...base, hash: 'SHA-1' }],
    ['no encoding', { ...base, encoding: undefined }],
    ['a raw encoding', { ...base, encoding: 'raw' }],
    ['a prefix that is not text', { ...base, prefix: 1 }],
    ['no inner verifier', { ...base, inner: undefined }],
    ['an inner without verify', { ...base, inner: { name: 'x', recognises: () => true } }],
    ['SHA-512 hex into bcrypt (128 bytes)', { ...base, hash: 'SHA-512' }],
    ['SHA-512 base64 into bcrypt (88 bytes)', { ...base, hash: 'SHA-512', encoding: 'base64' }],
  ])('refuses %s', (_, options) => {
    expect(() => hmacPepperVerifier(options as never)).toThrow(AuthConfigError);
  });

  it('takes SHA-256 in base64 into bcrypt (44 bytes)', () => {
    expect(() => hmacPepperVerifier({ ...base, encoding: 'base64' })).not.toThrow();
  });

  it('copies the key, so changing the caller array later changes nothing', async () => {
    const key = new TextEncoder().encode(PEPPER);
    const verifier = hmacPepperVerifier({ ...base, key });

    key.fill(0);
    expect(await verifier.verify(bcryptHexSha256.hash, bcryptHexSha256.password)).toBe(true);
  });
});
