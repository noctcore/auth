import { startLogin } from '../../../../../../device-code/routes';
import { auth, cliMeta } from '../../../../lib/auth';

// POST /api/device/code, called by the CLI. Not wrapped by `nextAuth.route`:
// the CLI sends no cookie and no Origin, so the wrapper's CSRF check would
// refuse it, and there is no session to protect. The start throttle, the
// client binding of the device code and the short life of the code protect it.
export async function POST(request: Request): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
  const reply = await startLogin(auth, body, cliMeta(request));

  return Response.json(reply.body, { status: reply.status, headers: { ...reply.headers } });
}
