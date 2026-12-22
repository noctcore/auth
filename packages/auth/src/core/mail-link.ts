/** The link a mail carries, built by the app's own function from a fresh token. */
import type { Logger } from '../ports/logger';
import { errorClassName } from '../shared/describe-error';

/** Which of the app's functions builds the link, and the mail it is for. */
interface MailLinkSource {
  readonly option:
    | 'urls.resetPassword'
    | 'urls.verifyEmail'
    | 'urls.confirmEmailChange'
    | 'urls.revertEmailChange'
    | 'invitations: url';
  readonly mail: 'reset' | 'verification' | 'email change' | 'invitation';
  readonly url: (token: string) => string;
}

/**
 * The link for `token`. When the app's function throws, the error is replaced
 * by one that cannot carry the token (theirs could quote it, and it would
 * reach the caller of the flow or the background task's log line); the log
 * names its class only.
 */
export function mailLink(
  core: { readonly logger: Logger },
  { option, mail, url }: MailLinkSource,
  token: string,
  userId: string,
): string {
  const problem = `${option} threw; no ${mail} mail was sent`;
  let built: { readonly link: string } | null = null;

  try {
    built = { link: url(token) };
  } catch (error) {
    core.logger.error(problem, { userId, error: errorClassName(error) });
  }

  // Thrown outside the catch and with no cause on purpose: the cause is the
  // error that could quote the token.
  if (built === null) throw new Error(problem);

  return built.link;
}
