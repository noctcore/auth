import { toPublicError } from '@noctcore/auth';
import { auth } from '../../../auth';
import { nextAuth } from '../../../next-auth';

// Public, so no session is needed, but the CSRF check still runs on every POST.
export const POST = nextAuth.route(
  async (request, { meta }) => {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;

    const result = await auth.register({
      email: typeof body.email === 'string' ? body.email : '',
      password: typeof body.password === 'string' ? body.password : '',
      meta,
    });

    if (!result.ok) return Response.json({ error: toPublicError(result) }, { status: 400 });

    // The same answer whether or not the address was taken.
    return Response.json({ status: 'check-your-email' }, { status: 202 });
  },
  { session: 'optional' },
);
