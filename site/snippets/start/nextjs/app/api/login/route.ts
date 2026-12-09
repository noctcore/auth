import { toPublicError } from '@noctcore/auth';
import { auth } from '../../../auth';
import { nextAuth } from '../../../next-auth';

export const POST = nextAuth.route(
  async (request, { setSession, readDeviceToken, meta }) => {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;

    const result = await auth.login({
      email: typeof body.email === 'string' ? body.email : '',
      password: typeof body.password === 'string' ? body.password : '',
      deviceToken: readDeviceToken(),
      meta,
    });

    // The same code for an unknown email and a wrong password.
    if (!result.ok) return Response.json({ error: toPublicError(result) }, { status: 401 });

    // Only a second-factor plugin turns a login into a challenge.
    if (result.value.kind === 'challenge') {
      return Response.json({ challenge: result.value.challenge, methods: result.value.methods });
    }

    // Writes the session cookie, the trusted-device cookie and a CSRF cookie
    // bound to the new session.
    setSession(result.value.session);

    return Response.json({ ok: true });
  },
  { session: 'optional' },
);
