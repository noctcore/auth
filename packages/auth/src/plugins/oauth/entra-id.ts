/**
 * Microsoft Entra ID: work and school accounts, of one organisation or many.
 *
 * Not `oidc()`: an app for several organisations signs in at the
 * `organizations` (or `common`) endpoint, whose discovery document names no
 * one issuer. Every organisation (tenant) issues its own ID tokens, so a
 * check against one fixed issuer cannot work, and a check that skips the
 * issuer would let any tenant speak for another.
 *
 * - The issuer is checked per token. The token's `tid` names the tenant, the
 *   issuer is built from it (`<authority>/<tid>/v2.0`), and the signature and
 *   every claim, `iss` included, are verified against that issuer. A key of
 *   the shared key set that Microsoft publishes for one tenant signs for that
 *   tenant only.
 * - Who may sign in: with a tenant id as `tenant`, that tenant only; with
 *   `allowedTenants`, the listed ones only. A person who signs in as a
 *   personal Microsoft account is refused, under `common` too. All refused as
 *   `tenant_not_allowed`. A guest of an admitted tenant is admitted, a
 *   personal account invited there included: its token carries the inviting
 *   tenant's `tid`, so who is a guest is that tenant's decision.
 * - The subject is `<tid>:<oid>`, both lowercase: the pair Microsoft names as
 *   the key of a person across apps. `oid` alone is scoped to its tenant, and
 *   `sub` differs per app registration. Stored accounts are found by it, so it
 *   never changes.
 * - The address counts as vouched only when the optional claim `xms_edov` is
 *   the boolean `true` (the owner of the address's domain was verified); the
 *   string `'1'`, which some tenants are reported to send, does not count. A
 *   tenant's admin can write any address into `email`, so one without the
 *   claim links nothing and creates nothing.
 * - The issuer stored with an account is the authority, not the tenant's: the
 *   tenant is in the subject already, and an account made through a stand-in
 *   never signs in at Microsoft.
 */
import { CodeChallengeMethod, OAuth2Client } from 'arctic';
import { allowLoopbackBases, checkBaseUrl } from './base-url';
import { OAuthError } from './errors';
import { unverifiedClaims, verifyIdToken, type Jwk } from './jwt';
import { cachedKeySet } from './key-set';
import { checkProviderId, checkRedirectUri } from './options';
import type { OAuthProvider } from './provider';
import { exchangeCode, refreshTokens } from './token';
import { assertStringList } from '../../shared/config-checks';
import { AuthConfigError } from '../../shared/errors';

/** Microsoft's public authority, and the issuer stored with each account made there. */
export const ENTRA_AUTHORITY = 'https://login.microsoftonline.com';

export interface EntraIdProviderOptions {
  /** The provider id in your routes, stored with each account. Default `microsoft`. */
  readonly id?: string;
  /** The application (client) id of the app registration. */
  readonly clientId: string;
  /** Sent as HTTP Basic credentials to the token endpoint. */
  readonly clientSecret: string;
  /** The one redirect URI of the app registration: an absolute https URL (http only on localhost). */
  readonly redirectUri: string;
  /**
   * Whose accounts the sign-in page offers: one tenant id (a GUID), or
   * `organizations` for any work or school account. `common` shows personal
   * accounts too, but signing in as one is refused. With `organizations` or
   * `common` and no `allowedTenants`, every organisation on Entra ID can sign in.
   */
  readonly tenant: string;
  /**
   * The tenant ids that may sign in, for an app of several organisations. At
   * least one; leave the key out to admit every tenant that `tenant` covers.
   * A key that is there but `undefined` is refused, as an empty list is, so an
   * unset environment variable cannot open the app to everyone. Do not drop
   * the key when the variable is unset: that admits everyone.
   */
  readonly allowedTenants?: readonly string[];
  /** Default `['openid', 'email', 'profile']`. Must include `openid` and `profile` (which carries `oid`). */
  readonly scopes?: readonly string[];
  /**
   * The authority to use instead of `https://login.microsoftonline.com`: a
   * national cloud (`https://login.microsoftonline.us`), or a local stand-in
   * for end-to-end tests. Every endpoint, the ID token's `iss` and the stored
   * issuer come from it. Checked when the provider is created, on the parsed
   * URL: https, or plain http only on a loopback host (`localhost`,
   * `127.0.0.0/8`, `[::1]`); no user name, password, query, fragment, space
   * or control character; trailing slashes are removed.
   */
  readonly authority?: string;
}

/** Microsoft's sign-in hosts. The keys they publish all name the issuer they sign for. */
const MICROSOFT_HOSTS: readonly string[] = [
  'login.microsoftonline.com',
  'login.microsoftonline.us',
  'login.partner.microsoftonline.cn',
];

/** The tenant of every personal Microsoft account; never an organisation. */
const PERSONAL_ACCOUNTS_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
const MULTI_TENANT: readonly string[] = ['organizations', 'common'];
const DEFAULT_SCOPES: readonly string[] = ['openid', 'email', 'profile'];
const REQUIRED_SCOPES: readonly string[] = ['openid', 'profile'];
const KEYS_TTL_MS = 3_600_000;

const lowerCased = (value: unknown) =>
  typeof value === 'string' ? value.trim().toLowerCase() : '';

/** A GUID claim in lowercase, the one spelling subjects are stored in; null when it is not one. */
function guidClaim(value: unknown): string | null {
  const guid = typeof value === 'string' ? value.toLowerCase() : '';

  return GUID.test(guid) ? guid : null;
}

function checkTenant(id: string, value: unknown): string {
  const tenant = lowerCased(value);

  if (!MULTI_TENANT.includes(tenant) && !GUID.test(tenant))
    throw new AuthConfigError(
      `entraId ${id}: tenant must be a tenant id (a GUID), 'organizations' or 'common'`,
    );

  return tenant;
}

/**
 * The allowed tenant ids; null when the option was left out. A list that names
 * nobody (empty, or a key that is there but undefined or null) is refused, not
 * read as "everyone".
 */
function checkAllowedTenants(
  id: string,
  options: EntraIdProviderOptions,
): ReadonlySet<string> | null {
  if (!('allowedTenants' in options)) return null;

  assertStringList(`entraId ${id}: allowedTenants`, options.allowedTenants);

  const tenants = (options.allowedTenants ?? []).map(lowerCased);

  if (tenants.length === 0 || !tenants.every((tenant) => GUID.test(tenant)))
    throw new AuthConfigError(
      `entraId ${id}: allowedTenants must name at least one tenant id (a GUID); to admit every tenant leave the key out, not undefined`,
    );

  return new Set(tenants);
}

function checkOptions(id: string, options: EntraIdProviderOptions): void {
  checkProviderId(id);
  checkRedirectUri(id, options.redirectUri);

  for (const name of ['clientId', 'clientSecret'] as const)
    if (typeof options[name] !== 'string' || options[name] === '')
      throw new AuthConfigError(`entraId ${id}: ${name} is required`);

  const { scopes } = options;

  assertStringList(`entraId ${id}: scopes`, scopes);

  if (scopes && !REQUIRED_SCOPES.every((scope) => scopes.includes(scope)))
    throw new AuthConfigError(`entraId ${id}: scopes must include 'openid' and 'profile'`);
}

/**
 * Whether a key of the shared set may sign for `issuer`: Microsoft names the
 * issuer each key is for, so there one that names none is refused. Another
 * authority, such as a stand-in, may publish a plain key set.
 */
function signsFor(key: Jwk, issuer: string, tenant: string, atMicrosoft: boolean): boolean {
  const { issuer: named } = key as { readonly issuer?: unknown };

  if (named === undefined) return !atMicrosoft;

  return typeof named === 'string' && named.replace(/\{tenantid\}/iu, tenant) === issuer;
}

/** Microsoft Entra ID sign-in (work and school accounts). */
export function entraId(options: EntraIdProviderOptions): OAuthProvider {
  const id = options.id ?? 'microsoft';

  checkOptions(id, options);

  const tenant = checkTenant(id, options.tenant);
  const allowed = checkAllowedTenants(id, options);

  const authority =
    options.authority === undefined
      ? ENTRA_AUTHORITY
      : checkBaseUrl(`entraId ${id}: authority`, options.authority);

  const atMicrosoft = MICROSOFT_HOSTS.includes(new URL(authority).hostname);
  const { clientId, clientSecret, redirectUri } = options;
  const scopes = [...(options.scopes ?? DEFAULT_SCOPES)];
  const base = `${authority}/${tenant}`;
  const client = new OAuth2Client(clientId, clientSecret, redirectUri);
  const keySet = cachedKeySet(KEYS_TTL_MS);

  /** The token's tenant, refused when it may not sign in here. */
  function admittedTenant(token: string): string {
    const tid = guidClaim(unverifiedClaims(token)['tid']);

    if (tid === null) throw new OAuthError('tenant_missing');

    const admitted =
      tid !== PERSONAL_ACCOUNTS_TENANT &&
      (MULTI_TENANT.includes(tenant) || tid === tenant) &&
      (allowed === null || allowed.has(tid));

    if (!admitted) throw new OAuthError('tenant_not_allowed');

    return tid;
  }

  const provider: OAuthProvider = {
    id,
    issuer: authority,
    redirectUri,
    authorizationUrl(input) {
      const url = client.createAuthorizationURLWithPKCE(
        `${base}/oauth2/v2.0/authorize`,
        input.state,
        CodeChallengeMethod.S256,
        input.codeVerifier,
        scopes,
      );

      url.searchParams.set('response_mode', 'query');
      url.searchParams.set('nonce', input.nonce);

      return Promise.resolve(url);
    },
    async exchange(input, context) {
      const { idToken, tokens } = await exchangeCode(context.http, {
        tokenEndpoint: `${base}/oauth2/v2.0/token`,
        clientId,
        clientSecret,
        redirectUri,
        code: input.code,
        codeVerifier: input.codeVerifier,
        now: context.now(),
      });

      if (idToken === null) throw new OAuthError('id_token_missing');

      // Read before the signature is checked, to know which issuer to check it against.
      const tid = admittedTenant(idToken);
      const issuer = `${authority}/${tid}/v2.0`;

      // The callback's `iss` (RFC 9207), when there is one, names the same tenant.
      if (input.issuer !== null && input.issuer !== issuer) throw new OAuthError('response_issuer');

      const claims = await verifyIdToken({
        token: idToken,
        keys: async (refresh) =>
          (await keySet(context, `${base}/discovery/v2.0/keys`, refresh)).filter((key) =>
            signsFor(key, issuer, tid, atMicrosoft),
          ),
        issuer,
        clientId,
        nonce: input.nonce,
        algorithms: ['RS256'],
        now: context.now(),
      });

      const oid = guidClaim(claims['oid']);

      if (oid === null) throw new OAuthError('object_id_missing');

      return {
        subject: `${tid}:${oid}`,
        email: typeof claims['email'] === 'string' ? claims['email'] : null,
        emailVerified: claims['xms_edov'] === true,
        tokens,
      };
    },
    refresh(input, context) {
      return refreshTokens(context.http, {
        tokenEndpoint: `${base}/oauth2/v2.0/token`,
        clientId,
        clientSecret,
        refreshToken: input.refreshToken,
        now: context.now(),
      });
    },
  };

  return allowLoopbackBases(provider, [authority]);
}
