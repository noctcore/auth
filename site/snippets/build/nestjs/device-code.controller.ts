import { Body, Controller, Inject, Post, Res } from '@nestjs/common';
import type { RequestMeta, StoredSession } from '@noctcore/auth';
import { AUTH, AuthMeta, CurrentSession, Public, RequireFreshAuth } from '@noctcore/auth-nestjs';
import type { AppAuth } from '../device-code/auth';
import { approveLogin, denyLogin, lookupLogin, pollLogin, startLogin } from '../device-code/routes';

type Session = StoredSession<Record<string, never>>;

interface Reply {
  status(code: number): unknown;
  setHeader(name: string, value: string): unknown;
}

/** Sends a snippet reply: its status and headers, then its body as the return value. */
function send(
  res: Reply,
  reply: { status: number; body: unknown; headers?: Record<string, string> },
) {
  res.status(reply.status);

  for (const [name, value] of Object.entries(reply.headers ?? {})) res.setHeader(name, value);

  return reply.body;
}

// The CLI's two routes. List both paths in `csrf.exempt` of AuthModule (the CLI
// sends no cookie and no Origin) and mark them @Public() so the session guard
// does not run either:
//
//   csrf: { secrets, allowedOrigins, exempt: ['/api/device/code', '/api/device/token'] }
@Controller('api/device')
export class DeviceCodeController {
  constructor(@Inject(AUTH) private readonly auth: AppAuth) {}

  @Public()
  @Post('code')
  start(
    @Body() body: Record<string, unknown>,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    return startLogin(this.auth, body, meta).then((reply) => send(res, reply));
  }

  @Public()
  @Post('token')
  poll(
    @Body() body: Record<string, unknown>,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    return pollLogin(this.auth, body, meta).then((reply) => send(res, reply));
  }

  // The approval page's routes: signed in, behind the CSRF check, not exempt.
  @Post('lookup')
  lookup(
    @Body() body: Record<string, unknown>,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    return lookupLogin(this.auth, session, body, meta).then((reply) => send(res, reply));
  }

  @Post('approve')
  @RequireFreshAuth()
  approve(
    @Body() body: Record<string, unknown>,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    return approveLogin(this.auth, session, body, meta).then((reply) => send(res, reply));
  }

  @Post('deny')
  deny(
    @Body() body: Record<string, unknown>,
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: Reply,
  ) {
    return denyLogin(this.auth, session, body, meta).then((reply) => send(res, reply));
  }
}
