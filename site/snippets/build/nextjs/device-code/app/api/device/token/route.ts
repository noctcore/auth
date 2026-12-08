import { pollLogin } from '../../../../../../device-code/routes';
import { auth, cliMeta } from '../../../../lib/auth';

// POST /api/device/token, polled by the CLI: unwrapped for the same reason as
// the start route, and never cached.
export async function POST(request: Request): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
  const reply = await pollLogin(auth, body, cliMeta(request));

  return Response.json(reply.body, { status: reply.status, headers: { ...reply.headers } });
}
