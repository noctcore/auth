import { Body, Controller, Get, Inject, Param, Post, Query, Req, Res } from '@nestjs/common';
import {
  appendSetCookie,
  type CookieSpec,
  type RequestMeta,
  type SetCookieTarget,
  type StoredSession,
} from '@noctcore/auth';
import {
  AUTH,
  AuthMeta,
  CurrentSession,
  Public,
  RequireFreshAuth,
  SessionCookies,
} from '@noctcore/auth-nestjs';
import type { AppAuth } from '../oidc/auth';
import { oauthRefusal } from '../oidc/status';

type Session = StoredSession<Record<string, never>>;

/** The part of the Express response used here. */
interface Reply extends SetCookieTarget {
  status(code: number): unknown;
  redirect(status: number, url: string): unknown;
}

// `appendSetCookie` adds the cookie as the module does, and marks the response
// `Cache-Control: private, no-store` so no shared cache keeps it.
function redirect(res: Reply, location: string, cookies: readonly CookieSpec[]) {
  for (const cookie of cookies) appendSetCookie(res, cookie);

  return res.redirect(302, location);
}

@Controller('auth')
export class OAuthController {
  constructor(
    @Inject(AUTH) private readonly auth: AppAuth,
    @Inject(SessionCookies) private readonly cookies: SessionCookies,
  ) {}

  // @Public(): a visitor with no session starts the flow. The guard still
  // resolves a session when there is one, and a GET also hands out the CSRF
  // cookie.
  @Public()
  @Get(':provider')
  async start(
    @Param('provider') provider: string,
    @Query('returnTo') returnTo: string | undefined,
    @AuthMeta() meta: RequestMeta,
    @Res() res: Reply,
  ) {
    const result = await this.auth.oauth.authorize({ provider, returnTo: returnTo ?? null, meta });

    if (!result.ok) return redirect(res, `/sign-in?error=${result.code}`, []);

    return redirect(res, result.value.url, [result.value.cookie]);
  }

  // The provider sends the browser back with a GET from another site: no CSRF
  // check applies to a safe method, and the flow's state cookie is the check.
  // `@CurrentSession()` is the session that started a link, or null.
  @Public()
  @Get(':provider/callback')
  async callback(
    @Param('provider') provider: string,
    // Express's parsed query as it is: a parameter sent twice arrives as an
    // array, which the plugin refuses (each parameter must appear once).
    @Query() query: Record<string, unknown>,
    @Req() req: { headers: { cookie?: string } },
    @CurrentSession() session: Session | null,
    @AuthMeta() meta: RequestMeta,
    @Res() res: Reply,
  ) {
    const result = await this.auth.oauth.callback({
      provider,
      params: query,
      cookieHeader: req.headers.cookie,
      session,
      meta,
    });

    // Clear the state cookie on every answer.
    const clear = result.clearStateCookie;

    if (!result.ok) return redirect(res, `/sign-in?error=${result.code}`, [clear]);

    const outcome = result.value;

    switch (outcome.kind) {
      case 'session': {
        // The session cookie, the device cookie and a CSRF cookie bound to the
        // session, as a sign-in route sets them.
        this.cookies.set(res, outcome.session);

        return redirect(res, outcome.returnTo, [clear]);
      }
      case 'challenge':
        return redirect(
          res,
          `/sign-in/second-factor?returnTo=${encodeURIComponent(outcome.returnTo)}#${outcome.challenge}`,
          [clear],
        );
      case 'linked':
        return redirect(res, outcome.returnTo, [clear]);
    }
  }
}

// No @Public(): these need a session, and the CSRF check runs on the POSTs.
@Controller('account/providers')
export class ProvidersController {
  constructor(@Inject(AUTH) private readonly auth: AppAuth) {}

  @Post(':provider/link')
  @RequireFreshAuth()
  async link(
    @Param('provider') provider: string,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    const result = await this.auth.oauth.authorizeLink({ session, provider, meta });

    if (!result.ok) {
      const refusal = oauthRefusal(result);

      res.status(refusal.status);

      return refusal.body;
    }

    appendSetCookie(res, result.value.cookie);

    return { url: result.value.url };
  }

  @Post(':provider/unlink')
  @RequireFreshAuth()
  async unlink(
    @Param('provider') provider: string,
    @Body() _body: unknown,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    const result = await this.auth.oauth.unlink({ session, provider, meta });

    // `last_sign_in_method`: no password and no other provider would be left.
    if (result.ok) return { unlinked: true };

    const refusal = oauthRefusal(result);

    res.status(refusal.status);

    return refusal.body;
  }
}
