import { nextAuth } from './auth';

/** The CSRF field every form renders: the token the proxy handed this browser, or null when it did not run. */
export async function csrfField(): Promise<{
  readonly name: string;
  readonly token: string | null;
}> {
  return { name: nextAuth.csrfFieldName, token: await nextAuth.csrfToken() };
}
