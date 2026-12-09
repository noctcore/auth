import type { IncomingMessage, ServerResponse } from 'node:http';
import { parseCookieHeader, type RequestMeta } from '@noctcore/auth';
import type { HostAuth } from './auth-for-host.ts';
import { originAllowed, type HostSettings } from './hosts.ts';

type Resolve = (host: string | undefined) => { auth: HostAuth; settings: HostSettings } | null;

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'private, no-store',
  });
  res.end(JSON.stringify(body));
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];

  for await (const chunk of req) chunks.push(chunk as Buffer);

  try {
    const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));

    return typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** One request: the host picks the instance, the host's own origin gates the writes. */
export async function handle(
  req: IncomingMessage,
  res: ServerResponse,
  resolve: Resolve,
): Promise<void> {
  const method = req.method ?? 'GET';

  // The Host header is read here and only here, as a key into the allowlist.
  const host = resolve(req.headers.host);

  if (host === null) return send(res, 421, { error: { code: 'misdirected' } });

  const { auth, settings } = host;
  const origin = req.headers.origin;

  // The first CSRF layer, against this host's own origin. The Node server guide adds the
  // other two, with `allowedOrigins` set to the same one origin.
  if (!originAllowed(settings, { method, origin })) {
    return send(res, 403, { error: { code: 'forbidden' } });
  }

  // Behind proxies, read the client address as the Node server guide does (`clientIp`).
  const meta: RequestMeta = {
    ip: req.socket.remoteAddress ?? 'unknown',
    userAgent: req.headers['user-agent'],
    origin,
  };

  const route = `${method} ${new URL(req.url ?? '/', settings.origin).pathname}`;

  if (route === 'GET /api/me') {
    const token = parseCookieHeader(req.headers.cookie).get(auth.cookieName) ?? null;
    const validated = token ? await auth.validateRequest({ token, meta }) : null;

    return send(res, 200, { signedIn: validated?.ok === true });
  }

  if (route === 'POST /api/password-reset/request') {
    const body = await readJson(req);
    const email = typeof body.email === 'string' ? body.email : '';

    // The same answer for every address; the mail goes out off this path.
    await auth.requestPasswordReset({ email, meta });

    return send(res, 202, { status: 'check-your-email' });
  }

  return send(res, 404, { error: { code: 'not_found' } });
}
