// The account blocks that need no state of their own: Server Components that
// pass the Server Actions to client forms.
import type { SessionSummary } from '@noctcore/auth';
import { deviceName, formatDay, timeAgo } from '@/lib/device';
import { ActionForm, type Csrf } from '../ui/action-form';
import { Badge, Block } from '../ui/block';
import { Field } from '../ui/field';
import { linkGitHub, unlinkGitHub } from './github/actions';
import { changePassword, revokeOtherSessions, revokeSession } from './actions';

export function PasswordBlock({ csrf }: { readonly csrf: Csrf }) {
  return (
    <Block
      title="Password"
      description="Changing it signs out every other device and renews this session."
    >
      <ActionForm
        action={changePassword}
        csrf={csrf}
        label="Change password"
        submit="Change password"
        busy="Changing…"
        purpose="change your password"
        resetOnSuccess
      >
        <Field
          name="currentPassword"
          label="Current password"
          type="password"
          autoComplete="current-password"
        />
        <Field
          name="newPassword"
          label="New password"
          type="password"
          autoComplete="new-password"
          hint="At least 12 characters."
          minLength={12}
        />
      </ActionForm>
    </Block>
  );
}

export function GitHubBlock({
  linkedAt,
  emailVerified,
  csrf,
}: {
  /** When GitHub was linked, or null when it is not. */
  readonly linkedAt: number | null;
  /** Linking needs a confirmed address: the plugin refuses it otherwise. */
  readonly emailVerified: boolean;
  readonly csrf: Csrf;
}) {
  return (
    <Block
      title="GitHub"
      description="A linked GitHub account signs you in here without a password. It is matched by GitHub's user id, never by the address."
    >
      <p className="email-line">
        <Badge ok={linkedAt !== null}>
          {linkedAt === null ? 'Not linked' : `Linked ${formatDay(linkedAt)}`}
        </Badge>
      </p>
      {linkedAt === null && !emailVerified ? (
        <p className="hint">
          Confirm your email address above first: only a confirmed account can link GitHub.
        </p>
      ) : linkedAt === null ? (
        <ActionForm
          action={linkGitHub}
          csrf={csrf}
          label="Link GitHub"
          submit="Link GitHub"
          busy="Going to GitHub…"
          tone="secondary"
          purpose="link GitHub"
        />
      ) : (
        <ActionForm
          action={unlinkGitHub}
          csrf={csrf}
          label="Unlink GitHub"
          submit="Unlink GitHub"
          busy="Unlinking…"
          tone="danger"
          purpose="unlink GitHub"
        />
      )}
    </Block>
  );
}

export function SessionsBlock({
  sessions,
  now,
  csrf,
}: {
  readonly sessions: readonly SessionSummary[];
  readonly now: number;
  readonly csrf: Csrf;
}) {
  const others = sessions.some((listed) => !listed.current);

  return (
    <Block
      title="Where you are signed in"
      description="Every browser and device with a session on this account. Signing one out needs a recent password."
    >
      <ul className="sessions" aria-label="Sessions">
        {sessions.map((listed) => (
          <li key={listed.handle} className="session">
            <div>
              <p className="session-name">
                {deviceName(listed.userAgent)}
                {listed.current ? <Badge ok>(this browser)</Badge> : null}
              </p>
              <p className="session-meta">
                Active {timeAgo(listed.lastActiveAt, now)} · since {formatDay(listed.createdAt)}
              </p>
            </div>
            {listed.current ? null : (
              <ActionForm
                action={revokeSession}
                csrf={csrf}
                label="Sign out that device"
                submit="Sign out"
                busy="Signing out…"
                tone="secondary"
                purpose="sign out that device"
                className="form inline"
              >
                <input type="hidden" name="handle" value={listed.handle} />
              </ActionForm>
            )}
          </li>
        ))}
      </ul>
      {others ? (
        <ActionForm
          action={revokeOtherSessions}
          csrf={csrf}
          label="Sign out other devices"
          submit="Sign out other devices"
          busy="Signing out…"
          tone="secondary"
          purpose="sign out every other device"
        />
      ) : null}
    </Block>
  );
}
