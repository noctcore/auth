// Shared setup for the base URL tests (tests/oauth/base-urls.test.ts, attacks
// A201 and A202): an app with built-in providers pointed at other bases, next
// to the fixture OIDC provider as `acme`, every provider request answered by
// the first in-memory server that knows it.
import type { OAuthOptions, OAuthProvider } from '../../src/plugins/oauth';
import { fixtureIdp } from './fixture-idp';
import { PROVIDER_CLIENT_ID, PROVIDER_CLIENT_SECRET, redirectUriFor } from './fixture-providers';
import { oauthApp, type OAuthApp } from './setup';

export const credentials = (provider: string) => ({
  clientId: PROVIDER_CLIENT_ID,
  clientSecret: PROVIDER_CLIENT_SECRET,
  redirectUri: redirectUriFor(provider),
});

/** Answers a request it knows, or null. */
export type Handler = (request: Request) => Promise<Response | null> | Response | null;

/** Every URL the plugin asked for, in order, next to the app. */
export interface BaseUrlApp extends OAuthApp {
  readonly requested: string[];
}

/**
 * An app with these providers next to `acme`. A request goes to the first
 * handler that answers it, then to the `acme` fixture.
 */
export async function baseUrlApp(
  providers: readonly OAuthProvider[],
  handlers: readonly Handler[],
  plugin: Partial<OAuthOptions> = {},
): Promise<BaseUrlApp> {
  const requested: string[] = [];
  let app: OAuthApp | null = null;

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    requested.push(request.url);

    for (const handle of handlers) {
      const answer = await handle(request);

      if (answer) return answer;
    }

    return (app as OAuthApp).idp.fetch(request);
  };

  app = await oauthApp({ providers, plugin: { http: { fetch }, ...plugin } });

  return Object.assign(app, { requested });
}

/** An OIDC fixture at `issuer` with the named client, on a clock set later with `setNow`. */
export async function oidcStandIn(issuer: string) {
  let now = () => Date.UTC(2026, 0, 1);

  const idp = await fixtureIdp({
    now: () => now(),
    issuer,
    clientId: PROVIDER_CLIENT_ID,
    clientSecret: PROVIDER_CLIENT_SECRET,
  });

  const handle: Handler = (request) =>
    request.url.startsWith(`${issuer}/`) ? idp.fetch(request) : null;

  return {
    idp,
    handle,
    /** Follows the app's clock, so the ID token's times agree with it. */
    setNow: (clock: () => number) => {
      now = clock;
    },
  };
}

/** A whole sign-in at `provider`, the person consenting through `approve`, the query changed by `edit`. */
export async function signInAt(
  app: OAuthApp,
  provider: string,
  approve: (authorizationUrl: string) => URLSearchParams,
  edit: (params: URLSearchParams) => void = () => undefined,
) {
  const request = await app.start({ provider });
  const params = approve(request.url);

  edit(params);

  return app.finish(params, app.cookieHeader(request), { provider });
}
