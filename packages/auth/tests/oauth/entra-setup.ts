// Microsoft Entra ID in memory: the OIDC fixture behind Entra's endpoints
// (`<authority>/<tenant segment>/...`), its ID tokens issued by the tenant the
// person belongs to, with `tid`, `oid` and, when asked, `xms_edov`.
import { entraId, ENTRA_AUTHORITY, type EntraIdProviderOptions } from '../../src/plugins/oauth';
import { baseUrlApp, credentials, signInAt, type BaseUrlApp } from './base-url-setup';
import { fixtureIdp } from './fixture-idp';
import { PROVIDER_CLIENT_ID, PROVIDER_CLIENT_SECRET } from './fixture-providers';

export const TENANT = '11111111-2222-4333-8444-555555555555';
export const OTHER_TENANT = '99999999-2222-4333-8444-555555555555';
export const PERSONAL = '9188040d-6c67-4c5b-b112-36a304b66dad';
export const OID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

/** The claims of a person of `tenant`, on top of the fixture's own. */
export const person = (
  tenant: string = TENANT,
  extra: Record<string, unknown> = {},
  authority: string = ENTRA_AUTHORITY,
): Record<string, unknown> => ({
  iss: `${authority}/${tenant}/v2.0`,
  tid: tenant,
  oid: OID,
  email: 'ada@example.com',
  xms_edov: true,
  ...extra,
});

export const provider = (options: Partial<EntraIdProviderOptions> = {}) =>
  entraId({ ...credentials('microsoft'), tenant: 'organizations', ...options });

/** `jwk` as Entra publishes it: naming the issuer it signs for, by default the template of every tenant. */
export const published = (
  jwk: object,
  issuer: unknown = `${ENTRA_AUTHORITY}/{tenantid}/v2.0`,
): object => ({ ...jwk, issuer });

export interface EntraApp extends BaseUrlApp {
  readonly entra: Awaited<ReturnType<typeof fixtureIdp>>;
  /** A whole sign-in of the person with these claims. */
  readonly signInWith: (
    claims: Record<string, unknown>,
    edit?: (params: URLSearchParams) => void,
  ) => ReturnType<typeof signInAt>;
}

/** An app with `entraId(options)` as `microsoft`, pointed at the fixture. */
export async function entraApp(
  options: Partial<EntraIdProviderOptions> = {},
  plugin: Parameters<typeof baseUrlApp>[2] = {},
): Promise<EntraApp> {
  let now = () => Date.UTC(2026, 0, 1);
  const base = `${options.authority ?? ENTRA_AUTHORITY}/${options.tenant ?? 'organizations'}`;

  const entra = await fixtureIdp({
    now: () => now(),
    issuer: base,
    clientId: PROVIDER_CLIENT_ID,
    clientSecret: PROVIDER_CLIENT_SECRET,
  });

  // A stand-in at another authority serves a plain key set.
  if (options.authority === undefined) entra.tweaks.keys = () => [published(entra.key.jwk)];

  // Entra's paths, served by the fixture's own.
  const paths: Record<string, string> = {
    [`${base}/oauth2/v2.0/token`]: `${base}/token`,
    [`${base}/discovery/v2.0/keys`]: `${base}/jwks`,
  };

  const app = await baseUrlApp(
    [provider(options)],
    [
      (request) => {
        const path = paths[request.url];

        return path === undefined ? null : entra.fetch(new Request(path, request));
      },
    ],
    plugin,
  );

  now = () => app.clock.now();

  const signInWith: EntraApp['signInWith'] = (claims, edit) => {
    entra.tweaks.claims = (own) => ({ ...own, ...claims });

    return signInAt(app, 'microsoft', (url) => entra.approve(url, 'pairwise-sub'), edit);
  };

  return Object.assign(app, { entra, signInWith });
}
