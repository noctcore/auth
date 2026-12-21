import { toPublicError, type RequestMeta } from '@noctcore/auth';
import type { AppAuth } from '../build/node-server/auth';

/** POST, from the "send it again" form after sign-up or on the page of a link that failed. */
export async function resendVerification(
  auth: AppAuth,
  input: { email: string; captchaToken?: string; meta: RequestMeta },
) {
  const result = await auth.resendEmailVerification(input);

  // A malformed address, a failed captcha or too many requests from this
  // client: none of them says anything about the address.
  if (!result.ok) return { error: toPublicError(result) };

  // Known, verified or unknown: the same answer, so show the same text.
  return { accepted: true };
}
