// Pins ID token verification for every supported algorithm and at the edge of
// every claim: a token signed by a real key of each kind verifies, a token
// that is one second or one character past a limit does not.
import { encodeBase64urlNoPadding } from '@oslojs/encoding';
import { describe, expect, it } from 'vitest';
import { verifyIdToken, type IdTokenAlgorithm, type Jwk } from '../../src/plugins/oauth';
import { verifyIdTokenWithAliases } from '../../src/plugins/oauth/jwt';
import { OAuthError } from '../../src/plugins/oauth';
import { CLIENT_ID, ISSUER } from './fixture-idp';

const NOW = Date.UTC(2026, 0, 1);
const NOW_S = NOW / 1000;
const NONCE = 'n'.repeat(64);
const encoder = new TextEncoder();
const part = (value: unknown) => encodeBase64urlNoPadding(encoder.encode(JSON.stringify(value)));

interface Kind {
  readonly alg: IdTokenAlgorithm;
  readonly generate: AlgorithmIdentifier | RsaHashedKeyGenParams | EcKeyGenParams;
  readonly sign: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
}

const rsa = (name: string, hash: string) =>
  ({
    name,
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash,
  }) as RsaHashedKeyGenParams;

const kinds: Kind[] = [
  ...(['256', '384', '512'] as const).map((bits) => ({
    alg: `RS${bits}` as IdTokenAlgorithm,
    generate: rsa('RSASSA-PKCS1-v1_5', `SHA-${bits}`),
    sign: { name: 'RSASSA-PKCS1-v1_5' },
  })),
  ...(
    [
      ['256', 32],
      ['384', 48],
      ['512', 64],
    ] as const
  ).map(([bits, saltLength]) => ({
    alg: `PS${bits}` as IdTokenAlgorithm,
    generate: rsa('RSA-PSS', `SHA-${bits}`),
    sign: { name: 'RSA-PSS', saltLength },
  })),
  {
    alg: 'ES256',
    generate: { name: 'ECDSA', namedCurve: 'P-256' },
    sign: { name: 'ECDSA', hash: 'SHA-256' },
  },
  {
    alg: 'ES384',
    generate: { name: 'ECDSA', namedCurve: 'P-384' },
    sign: { name: 'ECDSA', hash: 'SHA-384' },
  },
  { alg: 'EdDSA', generate: { name: 'Ed25519' }, sign: { name: 'Ed25519' } },
];

const claims = (extra: Record<string, unknown> = {}) => ({
  iss: ISSUER,
  sub: 'subject-1',
  aud: CLIENT_ID,
  iat: NOW_S,
  exp: NOW_S + 600,
  nonce: NONCE,
  ...extra,
});

async function keyFor(kind: Kind, kid = 'k') {
  const pair = (await crypto.subtle.generateKey(kind.generate, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;

  const jwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as Jwk;

  return { privateKey: pair.privateKey, jwk: { ...jwk, kid } as Jwk };
}

async function sign(
  kind: Kind,
  privateKey: CryptoKey,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = {},
) {
  const data = `${part({ alg: kind.alg, kid: 'k', ...header })}.${part(payload)}`;

  const signature = await crypto.subtle.sign(kind.sign, privateKey, encoder.encode(data));

  return `${data}.${encodeBase64urlNoPadding(new Uint8Array(signature))}`;
}

const rs256 = kinds[0] as Kind;
let rsaPair: ReturnType<typeof keyFor> | null = null;
const shared = () => (rsaPair ??= keyFor(rs256));

async function verifyWith(
  token: string,
  jwk: Jwk,
  algorithms: readonly IdTokenAlgorithm[] = ['RS256'],
  aliases: readonly string[] | null = null,
) {
  const input = {
    token,
    keys: async () => [jwk],
    issuer: ISSUER,
    clientId: CLIENT_ID,
    nonce: NONCE,
    algorithms,
    now: NOW,
  };

  return aliases ? verifyIdTokenWithAliases(input, aliases) : verifyIdToken(input);
}

async function reason(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof OAuthError) return error.reason;

    throw error;
  }

  throw new Error('expected a refusal');
}

describe('every supported algorithm', () => {
  it.each(kinds.map((kind) => [kind.alg, kind] as const))(
    '%s verifies a token signed by its key and refuses a flipped signature',
    async (_name, kind) => {
      const { privateKey, jwk } = await keyFor(kind);
      const token = await sign(kind, privateKey, claims());

      expect(await verifyWith(token, jwk, [kind.alg])).toMatchObject({ sub: 'subject-1' });

      const [h, p, s] = token.split('.') as [string, string, string];
      const flipped = `${s.startsWith('A') ? 'B' : 'A'}${s.slice(1)}`;

      expect(await reason(verifyWith(`${h}.${p}.${flipped}`, jwk, [kind.alg]))).toBe(
        'id_token_signature',
      );
    },
  );

  it('takes a key whose algorithm is written EdDSA or Ed25519, and no other', async () => {
    const kind = kinds.at(-1) as Kind;
    const { privateKey, jwk } = await keyFor(kind);
    const token = await sign(kind, privateKey, claims());

    for (const alg of ['EdDSA', 'Ed25519'])
      expect(await verifyWith(token, { ...jwk, alg } as Jwk, ['EdDSA'])).toBeTruthy();

    expect(await reason(verifyWith(token, { ...jwk, alg: 'ES256' } as Jwk, ['EdDSA']))).toBe(
      'id_token_key_unknown',
    );
  });

  it('refuses a key of the right type on another curve', async () => {
    const p256 = kinds.find((kind) => kind.alg === 'ES256') as Kind;
    const p384 = kinds.find((kind) => kind.alg === 'ES384') as Kind;
    const { jwk } = await keyFor(p384);
    const { privateKey } = await keyFor(p256);
    const token = await sign(p256, privateKey, claims());

    expect(await reason(verifyWith(token, jwk, ['ES256']))).toBe('id_token_key_unknown');
  });
});

describe('the key a token is checked against', () => {
  it('takes a key without use or alg, and one that names both', async () => {
    const { privateKey, jwk } = await shared();
    const token = await sign(rs256, privateKey, claims());
    const { use: _use, alg: _alg, ...bare } = { use: 'sig', alg: 'RS256', ...jwk } as Jwk;

    expect(await verifyWith(token, bare as Jwk)).toBeTruthy();
    expect(await verifyWith(token, { ...bare, use: 'sig', alg: 'RS256' } as Jwk)).toBeTruthy();

    expect(await reason(verifyWith(token, { ...bare, use: 'enc' } as Jwk))).toBe(
      'id_token_key_unknown',
    );

    expect(await reason(verifyWith(token, { ...bare, alg: 'PS256' } as Jwk))).toBe(
      'id_token_key_unknown',
    );
  });

  it('does not look at the curve of a key that is not an elliptic one', async () => {
    const { privateKey, jwk } = await shared();
    const token = await sign(rs256, privateKey, claims());

    expect(await verifyWith(token, { ...jwk, crv: 'P-256' } as Jwk)).toMatchObject({
      sub: 'subject-1',
    });
  });

  it('takes a token without kid from the only key, whatever its kid, and with kid only from that kid', async () => {
    const { privateKey, jwk } = await shared();
    const withoutKid = await sign(rs256, privateKey, claims(), { kid: undefined });

    expect(await verifyWith(withoutKid, { ...jwk, kid: 'any' } as Jwk)).toBeTruthy();

    const named = await sign(rs256, privateKey, claims(), { kid: 'wanted' });

    expect(await verifyWith(named, { ...jwk, kid: 'wanted' } as Jwk)).toBeTruthy();

    expect(await reason(verifyWith(named, { ...jwk, kid: 'other' } as Jwk))).toBe(
      'id_token_key_unknown',
    );
  });

  it('refuses a token without kid when two keys fit, and asks for the set once more first', async () => {
    const { privateKey, jwk } = await shared();
    const token = await sign(rs256, privateKey, claims(), { kid: undefined });
    const asked: boolean[] = [];

    const result = verifyIdToken({
      token,
      keys: async (refresh) => {
        asked.push(refresh);

        return [jwk, { ...jwk, kid: 'second' } as Jwk];
      },
      issuer: ISSUER,
      clientId: CLIENT_ID,
      nonce: NONCE,
      algorithms: ['RS256'],
      now: NOW,
    });

    expect(await reason(result)).toBe('id_token_key_ambiguous');
    expect(asked).toEqual([false]);
  });

  it('imports the public members only, and refuses a key it cannot import', async () => {
    const { privateKey, jwk } = await shared();
    const token = await sign(rs256, privateKey, claims());

    expect(await verifyWith(token, { ...jwk, d: 'secret', p: 'x', q: 'y' } as Jwk)).toBeTruthy();

    expect(await reason(verifyWith(token, { ...jwk, n: 'AQAB' } as Jwk))).toBe(
      'id_token_signature',
    );

    expect(await reason(verifyWith(token, { ...jwk, e: 5 } as unknown as Jwk))).toBe(
      'id_token_signature',
    );

    expect(await reason(verifyWith(token, { ...jwk, n: [jwk.n] } as unknown as Jwk))).toBe(
      'id_token_signature',
    );
  });
});

describe('the header and payload', () => {
  it('refuses a header or payload that is not a JSON object', async () => {
    const { privateKey, jwk } = await shared();
    const good = await sign(rs256, privateKey, claims());
    const [h, p, s] = good.split('.') as [string, string, string];

    for (const bad of ['null', '"text"', '5', 'true', '[]']) {
      const encoded = encodeBase64urlNoPadding(encoder.encode(bad));

      expect(await reason(verifyWith(`${encoded}.${p}.${s}`, jwk))).toBe('id_token_malformed');

      const data = `${h}.${encoded}`;

      const signature = new Uint8Array(
        await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, encoder.encode(data)),
      );

      expect(await reason(verifyWith(`${data}.${encodeBase64urlNoPadding(signature)}`, jwk))).toBe(
        'id_token_malformed',
      );
    }
  });
});

describe('the claims', () => {
  const run = async (extra: Record<string, unknown>, aliases: readonly string[] | null = null) => {
    const { privateKey, jwk } = await shared();

    return verifyWith(await sign(rs256, privateKey, claims(extra)), jwk, ['RS256'], aliases);
  };

  const refused = async (extra: Record<string, unknown>) => reason(run(extra));

  it('compares the issuer exactly, and takes a listed alias', async () => {
    expect(await refused({ iss: `${ISSUER}/` })).toBe('id_token_issuer');
    expect(await refused({ iss: 5 })).toBe('id_token_issuer');

    expect(await reason(run({ iss: 'accounts.example' }, ['other.example']))).toBe(
      'id_token_issuer',
    );

    expect(await run({ iss: 'accounts.example' }, ['accounts.example'])).toBeTruthy();
    expect(await run({ iss: ISSUER }, ['accounts.example'])).toBeTruthy();
  });

  it('checks the audience and the authorised party', async () => {
    expect(await refused({ aud: 'other' })).toBe('id_token_audience');
    expect(await refused({ aud: [] })).toBe('id_token_audience');
    expect(await run({ aud: [CLIENT_ID] })).toBeTruthy();
    expect(await run({ aud: CLIENT_ID, azp: CLIENT_ID })).toBeTruthy();
    expect(await refused({ aud: CLIENT_ID, azp: 'other' })).toBe('id_token_audience');
    expect(await refused({ aud: [CLIENT_ID, 'other'] })).toBe('id_token_audience');
    expect(await run({ aud: [CLIENT_ID, 'other'], azp: CLIENT_ID })).toBeTruthy();
    expect(await refused({ aud: [CLIENT_ID, 'other'], azp: 'other' })).toBe('id_token_audience');
  });

  it('wants an expiry strictly in the future', async () => {
    expect(await run({ exp: NOW_S + 1 })).toBeTruthy();
    expect(await refused({ exp: NOW_S })).toBe('id_token_expired');
    expect(await refused({ exp: '9999999999' })).toBe('id_token_expired');
    expect(await refused({ exp: undefined })).toBe('id_token_expired');
  });

  it('lets iat and nbf lead the clock by 60 seconds and no more', async () => {
    expect(await run({ iat: NOW_S + 60 })).toBeTruthy();
    expect(await refused({ iat: NOW_S + 61 })).toBe('id_token_issued_at');
    expect(await refused({ iat: undefined })).toBe('id_token_issued_at');
    expect(await refused({ iat: String(NOW_S) })).toBe('id_token_issued_at');
    expect(await run({ nbf: NOW_S + 60 })).toBeTruthy();
    expect(await refused({ nbf: NOW_S + 61 })).toBe('id_token_not_yet_valid');
    expect(await refused({ nbf: String(NOW_S) })).toBe('id_token_not_yet_valid');
    expect(await run({ nbf: NOW_S - 5 })).toBeTruthy();
  });

  it('wants the nonce as a string equal to the one sent', async () => {
    expect(await refused({ nonce: 'm'.repeat(64) })).toBe('id_token_nonce');
    expect(await refused({ nonce: 5 })).toBe('id_token_nonce');
    expect(await refused({ nonce: undefined })).toBe('id_token_nonce');
    expect(await refused({ nonce: [NONCE] })).toBe('id_token_nonce');
  });

  it('wants a subject of one to 255 characters', async () => {
    expect(await run({ sub: 's'.repeat(255) })).toMatchObject({ sub: 's'.repeat(255) });
    expect(await run({ sub: 's' })).toMatchObject({ sub: 's' });
    expect(await refused({ sub: 's'.repeat(256) })).toBe('id_token_subject');
    expect(await refused({ sub: '' })).toBe('id_token_subject');
    expect(await refused({ sub: 5 })).toBe('id_token_subject');
  });

  it('returns every claim of the token', async () => {
    expect(await run({ email: 'a@example.com', extra: { a: 1 } })).toMatchObject({
      email: 'a@example.com',
      extra: { a: 1 },
      iss: ISSUER,
    });
  });
});
