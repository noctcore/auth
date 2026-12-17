import type { NextRequest } from 'next/server.js';
import { AuthConfigError } from '@noctcore/auth';

/** Whether a character is a C0 control, a space or DEL: nothing a path starts with. */
export function hasControlOrSpace(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);

    if (code <= 0x20 || code === 0x7f) return true;
  }

  return false;
}

/**
 * The absolute URL of `path` on the origin the request came in on, for a
 * redirect from the proxy. `path` must start with exactly one `/` and hold no
 * backslash, control character or space, so no browser can read it as another
 * host (`//evil.com`, `/\evil.com`, `/<tab>/evil.com`). Only the pathname is
 * set; the request's query and fragment are dropped. Throws `AuthConfigError`
 * when `path` is not such a path or the result would leave the request's
 * origin.
 */
export function sameOriginLocation(request: NextRequest, path: string): string {
  if (
    !path.startsWith('/') ||
    path.startsWith('//') ||
    path.includes('\\') ||
    hasControlOrSpace(path)
  )
    throw new AuthConfigError(
      'A redirect path must start with a single "/" and name no other host',
    );

  const target = request.nextUrl.clone();

  target.pathname = path;
  target.search = '';
  target.hash = '';

  if (target.origin !== request.nextUrl.origin)
    throw new AuthConfigError('A redirect from the proxy must stay on the request origin');

  return target.href;
}
