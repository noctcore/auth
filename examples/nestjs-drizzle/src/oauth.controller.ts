// Sign-in through GitHub, and linking a GitHub account to a signed-in user.
// The plugin adds flows, never routes: these controllers are the routes. With
// no GitHub credentials configured they answer 404.
import {
  Controller,
  Get,
  Inject,
  NotFoundException,
  Param,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import {
  appendSetCookie,
  type CookieSpec,
  type RequestMeta,
  type SetCookieTarget,
  type StoredSession,
} from '@noctcore/auth';
import { oauthFlows } from '@noctcore/auth/oauth';
import {
  AUTH,
  AuthMeta,
  CurrentSession,
  Public,
  RequireFreshAuth,
  SessionCookies,
} from '@noctcore/auth-nestjs';
import type { AppAuth } from './auth';
import { checkedLocation } from './checked-location';
import { refusal } from './errors';

/** The one origin an authorization URL may send the browser to. */
const GITHUB_ORIGIN = 'https://github.com';

type Session = StoredSession<Record<string, never>>;

/** The part of the Express response used here. */
interface Reply extends SetCookieTarget {
  writeHead(status: number, headers: Record<string, string>): unknown;
  end(): unknown;
}

/**
 * A 302. Every location handed in is fixed: the provider's authorization URL
 * the plugin built and checked, a return path the plugin checked against its
 * allowlist when the flow started (never a value read from the callback), or
 * a literal path. `appendSetCookie` adds each cookie as the module does, and
 * marks the response `Cache-Control: private, no-store`.
 */
function found(
  res: Reply,
  location: string,
  cookies: readonly CookieSpec[],
  allowedOrigins: readonly string[] = [],
) {
  for (const cookie of cookies) appendSetCookie(res, cookie);

  res.writeHead(302, {
    location: checkedLocation(location, allowedOrigins),
    'referrer-policy': 'no-referrer',
  });

  res.end();
}

@Controller('auth/oauth')
export class OAuthController {
  constructor(
    @Inject(AUTH) private readonly auth: AppAuth,
    @Inject(SessionCookies) private readonly cookies: SessionCookies,
  ) {}

  private get flows() {
    const flows = oauthFlows(this.auth);

    if (!flows) throw new NotFoundException();

    return flows;
  }

  // @Public(): a visitor with no session starts the flow.
  @Public()
  @Get(':provider')
  async start(
    @Param('provider') provider: string,
    @Query('returnTo') returnTo: unknown,
    @AuthMeta() meta: RequestMeta,
    @Res() res: Reply,
  ) {
    const result = await this.flows.authorize({
      provider,
      returnTo: typeof returnTo === 'string' ? returnTo : null,
      meta,
    });

    if (!result.ok) return found(res, `/sign-in?error=${result.code}`, []);

    return found(res, result.value.url, [result.value.cookie], [GITHUB_ORIGIN]);
  }

  // GitHub sends the browser back with a GET from another site: no CSRF check
  // applies to a safe method, and the flow's state cookie is the check.
  // `@CurrentSession()` is the session that started a link, or null.
  @Public()
  @Get(':provider/callback')
  async callback(
    @Param('provider') provider: string,
    // Express's parsed query as it is: a parameter sent twice arrives as an
    // array, which the plugin refuses.
    @Query() query: Record<string, unknown>,
    @Req() req: { headers: { cookie?: string } },
    @CurrentSession() session: Session | null,
    @AuthMeta() meta: RequestMeta,
    @Res() res: Reply,
  ) {
    const result = await this.flows.callback({
      provider,
      params: query,
      cookieHeader: req.headers.cookie,
      session,
      meta,
    });

    // Clear the state cookie on every answer.
    const clear = result.clearStateCookie;

    if (!result.ok) return found(res, `/sign-in?error=${result.code}`, [clear]);

    const outcome = result.value;

    switch (outcome.kind) {
      case 'session':
        // The session cookie, the device cookie and a CSRF cookie bound to
        // the new session, as the sign-in route sets them.
        this.cookies.set(res, outcome.session);

        return found(res, outcome.returnTo, [clear]);
      case 'linked':
        return found(res, outcome.returnTo, [clear]);
      case 'challenge':
        // Only with a second factor, which this kit does not wire.
        return found(res, '/sign-in?error=second_factor_required', [clear]);
    }
  }
}

// No @Public(): these need a session, and the CSRF check runs on the POSTs.
@Controller('account/providers')
export class ProvidersController {
  constructor(@Inject(AUTH) private readonly auth: AppAuth) {}

  private get flows() {
    const flows = oauthFlows(this.auth);

    if (!flows) throw new NotFoundException();

    return flows;
  }

  /** The linked providers: the provider and when, never the provider's user id. */
  @Get()
  async list(@CurrentSession() session: Session) {
    const result = await this.flows.accounts(session);

    if (!result.ok) throw refusal(result);

    return { accounts: result.value };
  }

  /** Starts a link: the page sends the browser to `url`, and the callback above finishes it. */
  @RequireFreshAuth()
  @Post(':provider/link')
  async link(
    @Param('provider') provider: string,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    const result = await this.flows.authorizeLink({ session, provider, meta });

    if (!result.ok) throw refusal(result);

    appendSetCookie(res, result.value.cookie);

    return { url: result.value.url };
  }

  /** Refused with `last_sign_in_method` when no password and no other provider would be left. */
  @RequireFreshAuth()
  @Post(':provider/unlink')
  async unlink(
    @Param('provider') provider: string,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
  ) {
    const result = await this.flows.unlink({ session, provider, meta });

    if (!result.ok) throw refusal(result);

    return { unlinked: true };
  }
}
