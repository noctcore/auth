/**
 * The provider tokens the plugin keeps, sealed with the app's cipher. Each
 * token is sealed with the user, the provider, the subject and the field, in
 * the cipher's context and inside the plaintext, so a ciphertext moved to
 * another row, field or table does not open.
 */
import type { ProviderTokens } from './provider';
import type { Runtime } from './runtime';
import { SEALED_PURPOSE } from '../../crypto/purposes';
import type { StoredProviderAccount, StoredProviderTokens } from '../../ports/provider-accounts';
import type { SecretCipher } from '../../ports/two-factor';

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder('utf-8', { fatal: true });

/** The purpose a sealed provider token names, so no other ciphertext of the app passes for one. */
const TOKEN_PURPOSE = SEALED_PURPOSE.oauthToken;

type TokenField = 'access' | 'refresh';

/** What a sealed token is bound to. */
export interface TokenBinding {
  readonly userId: string;
  readonly provider: string;
  readonly subject: string;
}

/** What a dropped account keeps of its provider tokens. */
export const NO_TOKENS: StoredProviderTokens = {
  accessToken: null,
  refreshToken: null,
  accessTokenExpiresAt: null,
};

/**
 * The cipher's context and the plaintext both name the purpose, the provider,
 * the subject and the field. A cipher that binds only `userId` still refuses
 * a swap: the plaintext check in `openToken` fails for a ciphertext from
 * another row, field or table (a TOTP secret has no such plaintext at all).
 */
function tokenContext(binding: TokenBinding, field: TokenField) {
  return { ...binding, purpose: TOKEN_PURPOSE, field };
}

async function sealToken(
  cipher: SecretCipher,
  binding: TokenBinding,
  field: TokenField,
  token: string,
): Promise<string> {
  const { provider, subject } = binding;

  const plaintext = JSON.stringify({
    v: 1,
    purpose: TOKEN_PURPOSE,
    provider,
    subject,
    field,
    token,
  });

  return cipher.encrypt(utf8.encode(plaintext), tokenContext(binding, field));
}

/** The token, or null when the ciphertext does not open or was sealed for anything else. */
async function openToken(
  cipher: SecretCipher,
  binding: TokenBinding,
  field: TokenField,
  ciphertext: string,
): Promise<string | null> {
  let sealed: unknown;

  try {
    sealed = JSON.parse(
      fromUtf8.decode(await cipher.decrypt(ciphertext, tokenContext(binding, field))),
    );
  } catch {
    return null;
  }

  if (typeof sealed !== 'object' || sealed === null) return null;

  const fields = sealed as Record<string, unknown>;

  const bound =
    fields['v'] === 1 &&
    fields['purpose'] === TOKEN_PURPOSE &&
    fields['provider'] === binding.provider &&
    fields['subject'] === binding.subject &&
    fields['field'] === field;

  const token = fields['token'];

  return bound && typeof token === 'string' ? token : null;
}

/** The tokens as the store keeps them: sealed, or all null when the app keeps none. */
export async function sealTokens(
  r: Runtime,
  binding: TokenBinding,
  tokens: ProviderTokens,
): Promise<StoredProviderTokens> {
  const { cipher } = r.settings;

  if (!cipher) return NO_TOKENS;

  return {
    accessToken: await sealToken(cipher, binding, 'access', tokens.accessToken),
    refreshToken:
      tokens.refreshToken === null
        ? null
        : await sealToken(cipher, binding, 'refresh', tokens.refreshToken),
    accessTokenExpiresAt: tokens.accessTokenExpiresAt,
  };
}

/**
 * The account's kept tokens, opened for `userId`: null when none are kept (no
 * access token), `'unreadable'` when a ciphertext does not open for this
 * account (another row's, another field's, another table's). An empty
 * refresh token (an earlier version kept one as the provider sent it) opens
 * as none.
 */
export async function openTokens(
  cipher: SecretCipher,
  userId: string,
  account: StoredProviderAccount,
): Promise<ProviderTokens | 'unreadable' | null> {
  if (!account.accessToken) return null;

  const binding = { userId, provider: account.provider, subject: account.subject };

  // `openToken` never throws, so both decrypt at once.
  const [accessToken, refreshToken] = await Promise.all([
    openToken(cipher, binding, 'access', account.accessToken),
    account.refreshToken === null
      ? null
      : openToken(cipher, binding, 'refresh', account.refreshToken),
  ]);

  if (accessToken === null || (account.refreshToken !== null && refreshToken === null))
    return 'unreadable';

  return {
    accessToken,
    refreshToken: refreshToken === '' ? null : refreshToken,
    accessTokenExpiresAt: account.accessTokenExpiresAt,
  };
}
