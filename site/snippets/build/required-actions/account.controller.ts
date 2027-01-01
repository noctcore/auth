import { Body, Controller, Get, HttpException, Inject, Post, Res } from '@nestjs/common';
import { toPublicError, type RequestMeta, type ValidatedSession } from '@noctcore/auth';
import {
  AUTH,
  AuthMeta,
  CurrentSession,
  PendingAction,
  SessionCookies,
} from '@noctcore/auth-nestjs';
import type { AppAuth } from '../node-server/auth';

type Session = ValidatedSession<Record<string, never>>;

// A session that owes an action reaches only the routes marked for it (here,
// or on the controller). Every other route that needs a session answers 403
// action_required; a @Public() one without the mark gets no session.
@Controller('account')
export class RequiredActionsController {
  constructor(
    @Inject(AUTH) private readonly auth: AppAuth,
    @Inject(SessionCookies) private readonly cookies: SessionCookies,
  ) {}

  // Where the page sends the user: marked for any action.
  @PendingAction('*')
  @Get('actions')
  actions(@CurrentSession() session: Session) {
    return { pending: session.pendingActions ?? [] };
  }

  @PendingAction('change-password')
  @Post('password')
  async changePassword(
    @Body() body: { currentPassword: string; newPassword: string },
    @CurrentSession() session: Session,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: unknown,
  ) {
    const result = await this.auth.changePassword({ session, ...body, meta });

    // `password_unchanged` when the new password is the current one.
    if (!result.ok) throw new HttpException({ error: toPublicError(result) }, 400);

    // Every other session ended; this one is re-issued without the action.
    return this.cookies.set(res, result.value);
  }
}
