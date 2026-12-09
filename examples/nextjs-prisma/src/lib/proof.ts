// The answer to `fresh_auth_required` and `second_factor_required` for a
// Server Action: the form re-sends the action with a password or a code
// (src/app/ui/proof-prompt.tsx), and this proves them before the action runs
// again, all in one request.
//
// The order matters for a user with two-step sign-in. Re-entering the
// password (`reauthenticate`) issues a new session, and a step-up proof is
// kept per session, so a code proved before it would be gone. So the
// password goes first, the code is proved on the session it issued, and the
// action runs on that session too.
import type { AuthResult, RequestMeta, StoredSession } from '@noctcore/auth';
import type { SessionToWrite } from '@noctcore/auth-nextjs';
import { PROOF_FIELDS, type Proof, type Refused } from './action-state';
import { auth } from './auth';
import { field } from './form';

type Session = StoredSession<Record<string, never>>;

/** The part of a wrapped action's context a proof needs. */
export interface ProofContext {
  readonly signedIn: { readonly session: Session };
  readonly setSession: (issued: SessionToWrite) => unknown;
  readonly meta: RequestMeta;
}

/** Which prompt a refusal opens; null when no proof would help. */
export function proofFor(code: string): Proof | null {
  if (code === 'fresh_auth_required') return 'password';
  if (code === 'second_factor_required') return 'code';

  return null;
}

/** A refusal as the form shows it, with the prompt that answers it. */
export function refused(code: string, needs: Proof | null = proofFor(code)): Refused {
  return needs === null ? { ok: false, code } : { ok: false, code, needs };
}

/** A recovery code is 10 characters with a dash; an authenticator code is 6 digits. */
const isTotp = (code: string): boolean => /^\d{6}$/u.test(code);

// #region with-proof
/**
 * Proves what the form carries (the password, then the code), then runs
 * `action` on the session that stands after it. Answers the action's value,
 * or the refusal with the prompt the form should show next.
 */
export async function withProof<T>(
  context: ProofContext,
  form: FormData,
  action: (session: Session) => Promise<AuthResult<T>>,
): Promise<{ readonly ok: true; readonly value: T } | Refused> {
  const { meta, setSession } = context;
  let session = context.signedIn.session;

  const password = field(form, PROOF_FIELDS.password);
  const code = field(form, PROOF_FIELDS.code).trim();

  if (password !== '') {
    const renewed = await auth.reauthenticate({ session, password, meta });

    // A wrong password keeps the password prompt open.
    if (!renewed.ok) return refused(renewed.code, 'password');

    // The new session cookie and a CSRF token bound to it.
    setSession(renewed.value);
    session = renewed.value.session;
  }

  if (code !== '') {
    const proved = await auth.twoFactor.stepUp({
      session,
      proof: { kind: isTotp(code) ? 'totp' : 'recovery-code', code },
      meta,
    });

    if (!proved.ok) return refused(proved.code, 'code');
  }

  const result = await action(session);

  return result.ok ? { ok: true, value: result.value } : refused(result.code);
}
// #endregion with-proof
