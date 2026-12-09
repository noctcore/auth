import { cookies } from 'next/headers';
import type { CookieSpec } from '@noctcore/auth';

/**
 * Sets a cookie the core specified (the OAuth state cookie) from a Server
 * Action, with its attributes exactly as given. The adapter writes the
 * session cookies itself (`setSession`); a plugin's own cookie goes through
 * here.
 */
export async function setCookieSpec(spec: CookieSpec): Promise<void> {
  const { httpOnly, secure, sameSite, path, maxAge } = spec.attributes;

  (await cookies()).set(spec.name, spec.value, {
    httpOnly,
    secure,
    sameSite,
    path,
    ...(maxAge === undefined ? {} : { maxAge }),
  });
}
