import { oauthFlows } from '@noctcore/auth/oauth';
import type { Metadata } from 'next';
import { redirect } from 'next/navigation';
import { auth, config, nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { formatDay, timeAgo } from '@/lib/device';
import { messageFor } from '@/lib/messages';
import { ACCOUNT_SCOPES, ROUTES } from '@/lib/routes';
import { BlockIndex } from '../ui/block';
import { Screen } from '../ui/screen';
import { requestEmailVerification, verifyEmailCode } from './actions';
import { GitHubBlock, PasswordBlock, SessionsBlock } from './blocks';
import { EmailBlock } from './email-block';
import { createKey, revokeKey } from './keys/actions';
import { KeysBlock, type ListedKey } from './keys/keys-block';
import {
  confirmEnrollment,
  disableTwoFactor,
  forgetDevices,
  regenerateRecoveryCodes,
  startEnrollment,
} from './two-factor/actions';
import { TwoFactorBlock } from './two-factor/two-factor-block';

export const metadata: Metadata = { title: 'Account' };

/** What a GitHub link flow came back with: a fixed sentence, never text from the URL. */
function noticeFrom(params: Record<string, string | string[] | undefined>) {
  if (params['linked'] === 'github') return { text: 'GitHub is linked to this account.' };

  const error = params['error'];

  return typeof error === 'string' ? { text: messageFor(error), tone: 'stop' as const } : null;
}

export default async function AccountPage({
  searchParams,
}: {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  // Validated through the core on this request, whether or not the proxy ran.
  const signedIn = await nextAuth.requireSession();

  // The page decides what a refusal means; redirect() throws by design.
  if (!signedIn.ok) redirect(ROUTES.signIn);

  const { session, user } = signedIn.value;
  const meta = await nextAuth.requestMeta();
  const flows = oauthFlows(auth);
  const [sessions, twoFactor, keys, linked, csrf, params] = await Promise.all([
    auth.sessions.list(session),
    auth.twoFactor.status(session),
    auth.apiKeys.list({ session, meta }),
    flows === null ? null : flows.accounts(session),
    csrfField(),
    searchParams,
  ]);
  const now = Date.now();

  // Fields, not records: only what is rendered reaches the page.
  const listedKeys: ListedKey[] = keys.ok
    ? keys.value.map((key) => ({
        id: key.id,
        prefix: key.prefix,
        name: key.name,
        scopes: key.scopes,
        expires: key.expiresAt === null ? 'never expires' : `expires ${formatDay(key.expiresAt)}`,
        lastUsed:
          key.lastUsedAt === null ? 'never used' : `used ${timeAgo(key.lastUsedAt.getTime(), now)}`,
      }))
    : [];
  const github =
    linked?.ok === true ? linked.value.find((account) => account.provider === 'github') : undefined;

  return (
    <Screen
      title="Account"
      lead="Each change here proves something first, and renews the session when it does."
      notice={noticeFrom(params)}
      files={[
        'src/app/account/actions.ts',
        'src/app/account/two-factor/actions.ts',
        'src/app/account/keys/actions.ts',
        'src/lib/proof.ts',
      ]}
      notes={[
        {
          term: 'Fresh authentication',
          text: 'Setting up two-step sign-in, making a key, linking GitHub and signing out devices need a password entered in the last few minutes (`freshAuthAge`). When it is older, the action answers `fresh_auth_required` and the form asks for it in place, naming the change it is for.',
        },
        {
          term: 'Step-up with the second factor',
          text: 'With two-step sign-in on, the same changes also need a code proved in this session. The action answers `second_factor_required`, and the code goes to `twoFactor.stepUp`: a stolen password alone cannot remove the second factor.',
        },
        {
          term: 'Shown once',
          text: 'Recovery codes and API keys are stored as hashes, so the page shows them once, from the action that made them, and never again.',
        },
        {
          term: 'Handles, not session keys',
          text: 'The list names each session by a public handle. The key that finds a session in the store never leaves the server.',
        },
        {
          term: 'Rotation on every change',
          text: 'Each change that proves something (password, second factor, signing out others) issues a new session cookie and a new CSRF token through `setSession`.',
        },
      ]}
    >
      <BlockIndex
        titles={[
          'Email address',
          'Password',
          'Two-step sign-in',
          ...(flows === null ? [] : ['GitHub']),
          'API keys',
          'Where you are signed in',
        ]}
      />
      <EmailBlock
        identity={<span data-testid="email">Signed in as {user.email}</span>}
        verified={user.emailVerified}
        mode={config.emailVerification}
        csrf={csrf}
        requestVerification={requestEmailVerification}
        verifyCode={verifyEmailCode}
      />
      <PasswordBlock csrf={csrf} />
      <TwoFactorBlock
        enabled={twoFactor.ok && twoFactor.value.enabled}
        recoveryCodesRemaining={twoFactor.ok ? twoFactor.value.recoveryCodesRemaining : 0}
        csrf={csrf}
        startEnrollment={startEnrollment}
        confirmEnrollment={confirmEnrollment}
        regenerateRecoveryCodes={regenerateRecoveryCodes}
        disableTwoFactor={disableTwoFactor}
        forgetDevices={forgetDevices}
      />
      {flows === null ? null : (
        <GitHubBlock
          linkedAt={github?.createdAt ?? null}
          emailVerified={user.emailVerified}
          csrf={csrf}
        />
      )}
      <KeysBlock
        keys={listedKeys}
        scopes={ACCOUNT_SCOPES}
        csrf={csrf}
        createKey={createKey}
        revokeKey={revokeKey}
      />
      <SessionsBlock sessions={sessions} now={now} csrf={csrf} />
    </Screen>
  );
}
