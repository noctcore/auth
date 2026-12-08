import { Controller, Get, Inject, Req, Res } from '@nestjs/common';
import type { RequestMeta } from '@noctcore/auth';
import { AUTH, AuthMeta, Public } from '@noctcore/auth-nestjs';
import type { AppAuth } from '../api-keys/auth';
import { withKey } from '../api-keys/routes';
import { config } from '../node-server/config';

/** The part of the Express request used here. */
interface KeyRequest {
  /** Every copy of a header: `req.headers` keeps only the first `Authorization`. */
  readonly headersDistinct: Readonly<Record<string, string[] | undefined>>;
  readonly originalUrl: string;
}

interface Reply {
  status(code: number): unknown;
  setHeader(name: string, value: string): unknown;
}

// A key route reads no cookie and sends no Origin, so list its path in
// `csrf.exempt` of AuthModule and mark it @Public() so the session guard does
// not run either:
//
//   csrf: { secrets, allowedOrigins, exempt: ['/api/whoami'] }
//
// Exempt only routes that take a key and nothing else, and never fall back to
// the session cookie on one of them.
@Controller('api')
export class ApiKeysController {
  constructor(@Inject(AUTH) private readonly auth: AppAuth) {}

  @Public()
  @Get('whoami')
  async whoami(
    @Req() req: KeyRequest,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    // The full URL, so a key sent in the query string or the path is refused.
    const checked = await withKey(
      this.auth,
      { headers: req.headersDistinct, url: new URL(req.originalUrl, config.origin).href, meta },
      'repo:read',
    );

    if ('reply' in checked) {
      res.status(checked.reply.status);

      for (const [name, value] of Object.entries(checked.reply.headers ?? {})) {
        res.setHeader(name, value);
      }

      return checked.reply.body;
    }

    return { userId: checked.key.user.id, scopes: checked.key.scopes };
  }
}
