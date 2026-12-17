// Sign-in through an OpenID Connect provider (as `idp`) and through Google,
// GitHub and Discord, each when its credentials are in `AppOptions`. One
// plugin and one set of linking rules serve every provider:
//   GET  /api/oauth/:id/authorize?returnTo=    redirect to the provider (sets the state cookie)
//   GET  /api/oauth/:id/callback               the provider sends the browser back here
//   POST /api/oauth/:id/link                   signed in, fresh: { url } to send the browser to
//   POST /api/oauth/:id/unlink                 signed in, fresh
//   GET  /api/oauth/accounts                   signed in: the linked providers
import { failure, found, noSession, notFound, send } from '../http';
import type { App, Route } from '../types';

/** /api/oauth/:provider/(authorize|callback) */
const BROWSER = /^\/api\/oauth\/([a-z0-9-]{1,32})\/(authorize|callback)$/u;

/** /api/oauth/:provider/(link|unlink) */
const ACCOUNT = /^\/api\/oauth\/([a-z0-9-]{1,32})\/(link|unlink)$/u;

/** Where each provider's authorize page is: the only origins the browser may be sent to. */
const PROVIDER_ORIGINS = [
  'https://accounts.google.com',
  'https://github.com',
  'https://discord.com',
];

export function oauthRoutes({ oauthFlows, csrf, options }: App): Route[] {
  // No provider configured: no routes, so every path answers 404.
  if (!oauthFlows) return [];

  const flows = oauthFlows;

  // For the OpenID Connect provider the list holds only the issuer's origin.
  // A provider that serves its authorize page on another origin (a hosted
  // Cognito domain, say) needs that origin added here by name; never add the
  // endpoint discovery returned, which is the value being checked.
  const authorizeOrigins = [
    ...PROVIDER_ORIGINS,
    ...(options.oidc ? [new URL(options.oidc.issuer).origin] : []),
  ];

  return [
    {
      method: 'GET',
      path: '/api/oauth/accounts',
      handler: async ({ res, session }) => {
        if (!session) return noSession(res);

        const result = await flows.accounts(session);

        return result.ok ? send(res, 200, { accounts: result.value }) : failure(res, result);
      },
    },

    // The callback is a top-level navigation from the provider, so it answers
    // with a redirect: to the checked return path on success, to the sign-in
    // page with the error code otherwise, clearing the state cookie either way.
    {
      method: 'GET',
      path: BROWSER,
      handler: async ({ req, res, url, session, meta }, match) => {
        const provider = match[1] ?? '';

        if (match[2] === 'authorize') {
          const result = await flows.authorize({
            provider,
            returnTo: url.searchParams.get('returnTo'),
            meta,
          });

          if (!result.ok) return found(res, `/sign-in?error=${result.code}`);

          return found(res, result.value.url, [result.value.cookie], authorizeOrigins);
        }

        const result = await flows.callback({
          provider,
          params: url.searchParams,
          cookieHeader: req.headers.cookie,
          session,
          meta,
        });

        const clear = result.clearStateCookie;

        if (!result.ok) return found(res, `/sign-in?error=${result.code}`, [clear]);

        const outcome = result.value;

        // An account with a second factor gets a challenge, never a session.
        // It rides in the fragment (never a query, so no server log or Referer
        // sees it) to the second-factor page, which posts it with a code to
        // `POST /api/login/second-factor` (routes/two-factor.ts) and then goes
        // to `returnTo`, the path the plugin checked against its allowlist.
        if (outcome.kind === 'challenge')
          return found(
            res,
            `/sign-in/second-factor?returnTo=${encodeURIComponent(outcome.returnTo)}#${outcome.challenge}`,
            [clear],
          );

        if (outcome.kind === 'linked') return found(res, outcome.returnTo, [clear]);

        // A new session means a new CSRF binding.
        return found(res, outcome.returnTo, [
          clear,
          outcome.session.cookie,
          outcome.session.deviceCookie,
          csrf.cookieFor(outcome.session.session),
        ]);
      },
    },

    {
      method: 'POST',
      path: ACCOUNT,
      handler: async ({ res, session, meta }, match) => {
        if (!session) return noSession(res);

        const provider = match[1] ?? '';

        if (match[2] === 'link') {
          const result = await flows.authorizeLink({ session, provider, meta });

          return result.ok
            ? send(res, 200, { url: result.value.url }, [result.value.cookie])
            : failure(res, result);
        }

        if (match[2] === 'unlink') {
          const result = await flows.unlink({ session, provider, meta });

          return result.ok ? send(res, 200, { unlinked: true }) : failure(res, result);
        }

        return notFound(res);
      },
    },
  ];
}
