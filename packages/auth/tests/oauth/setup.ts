// Shared setup for the OAuth tests: an app with the plugin on in-memory stores
// and the generic OIDC provider pointed at the fixture provider, plus helpers
// that walk a browser through a flow.
import { decodeBase32IgnorePadding } from '@oslojs/encoding';
import type { StoredSession } from '../../src';
import {
  oauth,
  oidc,
  type AuthorizationRequest,
  type CallbackParams,
  type OAuthOptions,
  type OAuthProvider,
} from '../../src/plugins/oauth';
import { twoFactor } from '../../src/plugins/two-factor';
import { timeStep, totpCode } from '../../src/plugins/two-factor/totp';
import { MemoryProviderAccountStore, MemoryTwoFactorStore } from '../../src/testing';
import { testCipher } from '../two-factor/setup';
import { meta, setup } from '../flows/setup';
import { CLIENT_ID, CLIENT_SECRET, fixtureIdp, ISSUER, REDIRECT_URI } from './fixture-idp';

export { meta, PASSWORD, settled } from '../flows/setup';

type Session = StoredSession<Record<string, never>>;

export interface OAuthAppOptions {
  readonly plugin?: Partial<OAuthOptions>;
  readonly config?: Parameters<typeof setup>[0];
  /** Extra providers next to the OIDC one. */
  readonly providers?: readonly OAuthProvider[];
  /** Options of the OIDC provider. */
  readonly oidc?: Partial<Parameters<typeof oidc>[0]>;
  /** Adds the two-factor plugin. */
  readonly twoFactor?: boolean;
}

/** An app with the OAuth plugin and the fixture provider as `acme`. */
export async function oauthApp(options: OAuthAppOptions = {}) {
  let now = () => Date.UTC(2026, 0, 1);
  const idp = await fixtureIdp({ now: () => now() });
  const store = new MemoryProviderAccountStore();

  const provider = oidc({
    id: 'acme',
    issuer: ISSUER,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri: REDIRECT_URI,
    ...options.oidc,
  });

  const plugged = oauth({
    store,
    providers: [provider, ...(options.providers ?? [])],
    http: { fetch: idp.fetch },
    returnTo: { allowed: ['/app/', '/settings'] },
    perIp: { limit: 1000, window: '1m' },
    perAccount: { limit: 1000, window: '1m' },
    ...options.plugin,
  });

  const tf = options.twoFactor
    ? twoFactor({ store: new MemoryTwoFactorStore(), cipher: testCipher().cipher, issuer: 'Acme' })
    : null;

  const env = setup({
    ...options.config,
    plugins: [...(options.config?.plugins ?? []), ...(tf ? [tf] : []), plugged],
  });

  now = () => env.clock.now();

  const auth = env.auth as typeof env.auth & {
    oauth: ReturnType<NonNullable<typeof plugged.flows>>;
    twoFactor: ReturnType<NonNullable<NonNullable<typeof tf>['flows']>>;
  };

  /** The code an authenticator app shows for `secret` now. */
  const codeFor = (secret: string) =>
    totpCode(decodeBase32IgnorePadding(secret), timeStep(env.clock.now()));

  /** Turns on a second factor for the signed-in user; returns its secret. */
  async function enroll(session: Session): Promise<string> {
    const started = await auth.twoFactor.enroll({ session, meta: meta() });

    if (!started.ok) throw new Error(`enroll failed: ${started.reason}`);

    const confirmed = await auth.twoFactor.confirmEnrollment({
      session,
      code: codeFor(started.value.secret),
      meta: meta(),
    });

    if (!confirmed.ok) throw new Error(`confirm failed: ${confirmed.reason}`);

    env.clock.advance(30_000);

    return started.value.secret;
  }

  /** The `Cookie` header a browser sends back after `authorize` set the state cookie. */
  const cookieHeader = (request: AuthorizationRequest) =>
    `${request.cookie.name}=${request.cookie.value}`;

  /** Starts a sign-in at `acme`; throws when refused. */
  async function start(input: { returnTo?: string; rememberMe?: boolean; provider?: string } = {}) {
    const result = await auth.oauth.authorize({ provider: 'acme', meta: meta(), ...input });

    if (!result.ok) throw new Error(`authorize failed: ${result.reason}`);

    return result.value;
  }

  /** Finishes a flow with this query and cookie. */
  const finish = (
    params: CallbackParams,
    cookie: string | null,
    extra: { session?: Session | null; provider?: string } = {},
  ) =>
    auth.oauth.callback({
      provider: extra.provider ?? 'acme',
      params,
      cookieHeader: cookie,
      session: extra.session ?? null,
      meta: meta(),
    });

  /** A whole sign-in as `subject` at the provider. */
  async function signIn(subject: string, input: { returnTo?: string; rememberMe?: boolean } = {}) {
    const request = await start(input);

    return finish(idp.approve(request.url, subject), cookieHeader(request));
  }

  /** A signed-in password user with a verified address. */
  async function passwordUser(email = 'ada@example.com', verified = true) {
    const { token, session } = await env.signedInUser(email);

    if (verified) await env.stores.users.markEmailVerified(session.userId, email as never);

    return { token, session: session as Session, userId: session.userId, email };
  }

  /** Links `subject` to the signed-in user from inside the session. */
  async function link(session: Session, subject: string) {
    const started = await auth.oauth.authorizeLink({ session, provider: 'acme', meta: meta() });

    if (!started.ok) throw new Error(`authorizeLink failed: ${started.reason}`);

    return finish(idp.approve(started.value.url, subject), cookieHeader(started.value), {
      session,
    });
  }

  return {
    ...env,
    auth,
    idp,
    store,
    provider,
    cookieHeader,
    start,
    finish,
    signIn,
    passwordUser,
    link,
    codeFor,
    enroll,
  };
}

export type OAuthApp = Awaited<ReturnType<typeof oauthApp>>;
