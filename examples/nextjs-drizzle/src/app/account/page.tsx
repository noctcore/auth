import type { Metadata } from 'next';
import { redirect } from 'next/navigation';
import type { ReactNode } from 'react';
import { ActionForm } from '@/app/ui/action-form';
import { Field } from '@/app/ui/field';
import { readNotice, type SearchParams } from '@/app/ui/notice';
import { Screen } from '@/app/ui/screen';
import { Submit } from '@/app/ui/submit';
import { auth, nextAuth, oauthFlows } from '@/lib/auth';
import { FRESH_AUTH_MINUTES } from '@/lib/config';
import { csrfField } from '@/lib/csrf';
import { deviceName, timeAgo } from '@/lib/device';
import { MAIL_HINT } from '@/lib/messages';
import {
  linkGitHub,
  reauthenticate,
  resendVerification,
  revokeSession,
  unlinkGitHub,
} from './actions';

export const metadata: Metadata = { title: 'Your account' };

/** A titled block of the page. */
function Block({
  id,
  title,
  description,
  children,
}: {
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly children: ReactNode;
}) {
  return (
    <section className="block" aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
      <p className="block-description">{description}</p>
      <div className="block-body">{children}</div>
    </section>
  );
}

export default async function AccountPage({
  searchParams,
}: {
  readonly searchParams: SearchParams;
}) {
  // Validated through the core on this request, whether or not the proxy ran.
  const signedIn = await nextAuth.requireSession();

  // The page decides what a refusal means; redirect() throws by design.
  if (!signedIn.ok) redirect('/login?notice=session-ended');

  const { session, user } = signedIn.value;
  const flows = oauthFlows();

  const [sessions, linked, csrf] = await Promise.all([
    auth.sessions.list(session),
    flows ? flows.accounts(session) : null,
    csrfField(),
  ]);

  const github = linked?.ok
    ? (linked.value.find((account) => account.provider === 'github') ?? null)
    : null;
  const fresh = auth.requireFreshAuth(session).ok;

  return (
    <Screen
      title="Your account"
      notice={await readNotice(searchParams)}
      files={['src/app/account/page.tsx', 'src/app/account/actions.ts']}
      notes={[
        {
          term: 'Checked on every request',
          text: 'The page reads the session through the core with `requireSession()`, whether or not the proxy ran. The proxy only checks that a cookie is there.',
        },
        {
          term: 'Fields, not records',
          text: 'Only what is rendered reaches the page: no password hash, no session token, no store key, not even in the RSC payload.',
        },
        {
          term: 'Handles, not keys',
          text: 'Each session is named by its public `handle`. Signing another device out takes the handle and returns a sentence, so the store key stays on the server.',
        },
        {
          term: 'A fresh proof',
          text: `Signing another device out, linking and unlinking GitHub ask for a password proof from the last ${FRESH_AUTH_MINUTES} minutes (\`freshAuth\`). Confirming the password issues a new session.`,
        },
      ]}
    >
      <Block
        id="email-heading"
        title="Email address"
        description="Confirming the address proves the mailbox is yours."
      >
        <p className="email-line">
          <span data-testid="email">{user.email}</span>
          <span
            className={user.emailVerified ? 'badge badge-ok' : 'badge'}
            data-testid="email-status"
          >
            {user.emailVerified ? 'Confirmed' : 'Not confirmed'}
          </span>
        </p>
        {user.emailVerified ? null : (
          <ActionForm action={resendVerification} csrf={csrf} label="Send a new link">
            <p className="hint">{MAIL_HINT}</p>
            <div className="form-actions">
              <Submit label="Send a new link" busy="Sending…" tone="secondary" />
            </div>
          </ActionForm>
        )}
      </Block>

      {fresh ? null : (
        <Block
          id="proof-heading"
          title="Confirm your password"
          description={`Your last password proof is more than ${FRESH_AUTH_MINUTES} minutes old. Confirm it to sign out other devices or change how you sign in.`}
        >
          <ActionForm
            action={reauthenticate}
            csrf={csrf}
            label="Confirm your password"
            fieldFor={{ invalid_credentials: 'password' }}
          >
            <Field
              name="password"
              label="Password"
              type="password"
              autoComplete="current-password"
            />
            <div className="form-actions">
              <Submit label="Confirm" busy="Checking…" />
            </div>
          </ActionForm>
        </Block>
      )}

      {flows ? (
        <Block
          id="methods-heading"
          title="Sign-in methods"
          description="GitHub can sign you in to this account once it is linked."
        >
          <div className="method">
            <div>
              <p className="method-name">GitHub</p>
              <p className="method-meta" data-testid="github-status">
                {github ? `Linked ${timeAgo(github.createdAt)}` : 'Not linked'}
              </p>
            </div>
            {github ? (
              <ActionForm
                action={unlinkGitHub}
                csrf={csrf}
                label="Unlink GitHub"
                className="method-form"
              >
                <Submit label="Unlink" busy="Unlinking…" tone="danger" />
              </ActionForm>
            ) : user.emailVerified ? (
              <ActionForm
                action={linkGitHub}
                csrf={csrf}
                label="Link GitHub"
                className="method-form"
              >
                <Submit label="Link GitHub" busy="Opening GitHub…" tone="secondary" />
              </ActionForm>
            ) : (
              // The plugin links a provider only to an account whose address is confirmed.
              <p className="method-note">
                <a href="#email-heading">Confirm your address</a> to link GitHub.
              </p>
            )}
          </div>
        </Block>
      ) : null}

      <Block
        id="sessions-heading"
        title="Where you are signed in"
        description="Sign out a device you no longer use or do not recognise."
      >
        <ul className="sessions" aria-label="Sessions">
          {sessions.map((listed) => (
            <li key={listed.handle} className="session">
              <div>
                <p className="session-name">
                  {deviceName(listed.userAgent ?? '')}
                  {listed.current ? <span className="badge badge-ok">This browser</span> : null}
                </p>
                <p className="session-meta">
                  Active{' '}
                  <time dateTime={new Date(listed.lastActiveAt).toISOString()}>
                    {timeAgo(listed.lastActiveAt)}
                  </time>
                </p>
              </div>
              {listed.current ? null : (
                <ActionForm
                  action={revokeSession}
                  csrf={csrf}
                  label="Sign out that device"
                  className="method-form"
                >
                  <input type="hidden" name="handle" value={listed.handle} />
                  <Submit label="Sign out" busy="Signing out…" tone="danger" />
                </ActionForm>
              )}
            </li>
          ))}
        </ul>
      </Block>
    </Screen>
  );
}
