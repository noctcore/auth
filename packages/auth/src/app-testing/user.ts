/**
 * `testUser`: an account for an app's end-to-end test, made through the real
 * flows, so it is the account a person who signed up would have.
 *
 * - Sign-up is `auth.register`: the email rules, the password policy, the
 *   captcha (pass `captchaToken`), the limits and the hooks all apply. An
 *   address that already has an account is refused before it is tried: a
 *   suite that reuses an address has a bug to hear about.
 * - `verified` signs in with the password (`auth.login`) and redeems a
 *   verification link for the account with `auth.verifyEmailLink`, the flow
 *   a click on the mailed link runs: the link is minted here instead of read
 *   out of a mailbox, for the account and address the mail would name.
 * - `twoFactor` enrolls a TOTP factor through the plugin's own flows
 *   (`enroll`, then `confirmEnrollment`, or the enrollment challenge a login
 *   gets when the app requires a factor) and returns the secret, so the test
 *   computes codes with `authenticatorCode`. The confirmation spends the
 *   previous 30-second step, leaving the current one to a sign-in.
 * - Every session these steps made is signed out before it returns: the
 *   account has none, and the test signs in with the form or `testSession`.
 *
 * Guide: Build, "Testing your app".
 */
import { decodeBase32IgnorePadding, encodeBase64urlNoPadding } from '@oslojs/encoding';
import { assertAuthAllowsHelpers } from '../shared/test-helpers';
import type { IssuedSession } from '../core/plugin-context';
import { randomBytes } from '../crypto/random';
import { TOKEN_PURPOSE } from '../crypto/purposes';
import { timeStep, totpCode } from '../plugins/two-factor/totp';
import type { AuthUser } from '../ports/stores';
import type { RequestMeta } from '../shared/meta';
import {
  helperMeta,
  refusedBy,
  twoFactorFlows,
  type TestAuth,
  type TwoFactorFlows,
} from './shared';

export interface TestUserInput<U extends AuthUser, A> {
  /** The auth your test made with `allowTestHelpers: true`, on the app's stores. */
  readonly auth: TestAuth<U, A>;
  readonly email: string;
  /** Default: a random one of 29 characters, returned as `password`. */
  readonly password?: string;
  /** Verify the address. Default false. */
  readonly verified?: boolean;
  /** Enroll a TOTP factor (needs the two-factor plugin in the auth). Default false. */
  readonly twoFactor?: boolean;
  /** The token the app's captcha passes, for sign-up and sign-in (`testCaptcha().token`). */
  readonly captchaToken?: string;
  /** The requests the steps act as. Default: a documentation address of its own, see `helperMeta`. */
  readonly meta?: Partial<RequestMeta>;
}

export interface TestUser<U extends AuthUser> {
  readonly id: string;
  /** The address as the account holds it, normalized. */
  readonly email: string;
  readonly password: string;
  /** The account as the store holds it, after every step. */
  readonly user: U;
  /** The factor's base32 secret with `twoFactor`, for `authenticatorCode`; else null. */
  readonly totpSecret: string | null;
  /** The recovery codes the enrollment showed with `twoFactor`; else null. */
  readonly recoveryCodes: readonly string[] | null;
}

/** How long the verification link minted for `verified` is good for. */
const VERIFICATION_TTL_MS = 10 * 60 * 1000;

/** The code of the step before the one at `now`: the plugin accepts one step of drift. */
function previousCode(secret: string, now: number): string {
  return totpCode(decodeBase32IgnorePadding(secret), timeStep(now) - 1);
}

interface Enrolled {
  readonly secret: string;
  readonly recoveryCodes: readonly string[];
}

/** Enrolls a factor for the signed-in `session`. */
async function enrollSession<A>(
  twoFactor: TwoFactorFlows<A>,
  issued: IssuedSession<A>,
  now: number,
  meta: RequestMeta,
): Promise<Enrolled> {
  const started = await twoFactor.enroll({ session: issued.session, meta });

  if (!started.ok) throw refusedBy('testUser', 'the enrollment', started);

  const confirmed = await twoFactor.confirmEnrollment({
    session: issued.session,
    code: previousCode(started.value.secret, now),
    meta,
  });

  if (!confirmed.ok) throw refusedBy('testUser', 'the enrollment confirmation', confirmed);

  return { secret: started.value.secret, recoveryCodes: confirmed.value.recoveryCodes };
}

export async function testUser<U extends AuthUser, A>(
  input: TestUserInput<U, A>,
): Promise<TestUser<U>> {
  const { auth } = input;

  assertAuthAllowsHelpers(auth, 'testUser');

  // The core's lookup, exact match only, as the flows make it.
  const core = auth.context;
  const email = auth.normalizeEmail(input.email);

  if (email === null) throw new Error('testUser: email is not an address the auth accepts');

  if (await core.findCredentialByEmail(email))
    throw new Error(`testUser: ${email} already has an account`);

  const twoFactor = input.twoFactor === true ? twoFactorFlows(auth) : null;

  if (input.twoFactor === true && !twoFactor)
    throw new Error('testUser: twoFactor needs the two-factor plugin in the auth');

  const password = input.password ?? `test-${encodeBase64urlNoPadding(randomBytes(18))}`;
  const meta = helperMeta(input.meta);
  const captcha = input.captchaToken === undefined ? {} : { captchaToken: input.captchaToken };

  const registered = await auth.register({ email, password, meta, ...captcha });

  if (!registered.ok) throw refusedBy('testUser', 'the sign-up', registered);

  // Sign-up may write the account after it answers (the same answer for a
  // taken address): wait for that before reading it.
  await auth.flush();

  const credential = await core.findCredentialByEmail(email);

  if (!credential) throw new Error(`testUser: the sign-up of ${email} made no account`);

  let issued: IssuedSession<A> | null = registered.value.session;
  let enrolled: Enrolled | null = null;

  if (input.verified === true || twoFactor) {
    if (!issued) {
      const login = await auth.login({ email, password, meta, ...captcha });

      if (!login.ok) throw refusedBy('testUser', 'the sign-in', login);

      if (login.value.kind === 'session') issued = login.value.session;
      else if (twoFactor && login.value.methods.includes('enroll')) {
        // The app requires a factor of this account: the login's challenge enrolls it.
        const { challenge } = login.value;
        const started = await twoFactor.enroll({ challenge, meta });

        if (!started.ok) throw refusedBy('testUser', 'the enrollment', started);

        const passed = await twoFactor.verifyChallenge({
          challenge,
          proof: {
            kind: 'totp',
            code: previousCode(started.value.secret, core.clock.now()),
          },
          meta,
        });

        if (!passed.ok) throw refusedBy('testUser', 'the enrollment challenge', passed);

        issued = passed.value.session;

        enrolled = {
          secret: started.value.secret,
          recoveryCodes: passed.value.recoveryCodes ?? [],
        };
      } else
        throw new Error(
          `testUser: the sign-in of ${email} asked for ${login.value.methods.join(', ')}`,
        );
    }

    if (input.verified === true) {
      const { token } = await core.tokens.issueLink(
        TOKEN_PURPOSE.emailVerification,
        credential.id,
        VERIFICATION_TTL_MS,
        { email },
      );

      const verified = await auth.verifyEmailLink({ token, session: issued.session, meta });

      if (!verified.ok) throw refusedBy('testUser', 'the email verification', verified);

      // The verification ended the account's sessions and re-issued this one.
      if (!verified.value.session)
        throw new Error(`testUser: the verification of ${email} re-issued no session`);

      issued = verified.value.session;
    }

    if (twoFactor && !enrolled)
      enrolled = await enrollSession(twoFactor, issued, core.clock.now(), meta);
  }

  if (issued) await auth.logout({ token: issued.token, meta });

  const user = await core.users.findById(credential.id);

  if (!user) throw new Error(`testUser: the account of ${email} is gone`);

  return {
    id: user.id,
    email: user.email,
    password,
    user,
    totpSecret: enrolled?.secret ?? null,
    recoveryCodes: enrolled?.recoveryCodes ?? null,
  };
}
