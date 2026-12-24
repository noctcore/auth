/**
 * The mail events, with the fields each carries and a plain default subject
 * and body an app can copy into its own templates.
 *
 * The library still never renders or sends mail (ports/mail.ts): these are
 * text for your templates, not a renderer. A body names a field as `{field}`;
 * fill it in with your template engine, escape it if the mail is HTML, and
 * format dates and counts for the reader's language. Optional fields
 * (`code` and `url` of `verify-email`, `permanent`, `reset`, `uncertain`) change what the
 * mail should say: the `fields` list marks them with `?`, and the default
 * body covers the common case.
 *
 * Browser-sized: types only from ports/mail.ts, no runtime imports.
 *
 * Guide: Build, "Translating results and mails".
 */
import type { AuthMailEvent } from './mail';

/** Every field name of one mail event type, across the variants of a union. */
type FieldsOf<T> = T extends unknown ? Exclude<keyof T, 'type'> & string : never;

/** The type names of the mail events. */
export type MailEventType = AuthMailEvent['type'];

/** A field of the mail event `T`, with `?` when the event may leave it out. */
export type MailEventField<T extends MailEventType> =
  | FieldsOf<Extract<AuthMailEvent, { type: T }>>
  | `${FieldsOf<Extract<AuthMailEvent, { type: T }>>}?`;

/** One mail event: the fields it carries, and a default subject and body. */
export interface MailEventEntry<T extends MailEventType = MailEventType> {
  /** When a flow sends it. */
  readonly sentWhen: string;
  readonly fields: readonly MailEventField<T>[];
  /** The default subject, in English. */
  readonly subject: string;
  /** The default plain-text body, in English, with `{field}` placeholders. */
  readonly body: string;
}

/**
 * A subject and a body per mail event type. Write an app's templates with
 * `satisfies MailTemplates`: the build fails when an event has no template.
 */
export type MailTemplates = {
  readonly [T in MailEventType]: { readonly subject: string; readonly body: string };
};

export const MAIL_EVENTS = Object.freeze({
  'verify-email': {
    sentWhen: 'A new account registers, or a signed-in user asks for another verification.',
    fields: ['to', 'userId', 'code?', 'url?', 'expiresAt', 'dedupeKey'],
    subject: 'Verify your email address',
    body: 'Enter this code to verify your email address: {code}\n\nOr open this link: {url}\n\nThe code and the link expire at {expiresAt}. If you did not create an account, ignore this mail.',
  },
  'password-reset': {
    sentWhen: 'A password reset was asked for a known address (link mode).',
    fields: ['to', 'userId', 'url', 'expiresAt', 'meta?', 'dedupeKey'],
    subject: 'Reset your password',
    body: 'Open this link to choose a new password: {url}\n\nThe link expires at {expiresAt}. If you did not ask for a reset, ignore this mail; your password stays the same.',
  },
  'password-reset-code': {
    sentWhen: 'A password reset was asked for a known address (code mode).',
    fields: ['to', 'userId', 'code', 'expiresAt', 'meta?', 'dedupeKey'],
    subject: 'Your password reset code',
    body: 'Enter this code to choose a new password: {code}\n\nThe code expires at {expiresAt}. If you did not ask for a reset, ignore this mail; your password stays the same.',
  },
  'password-changed': {
    sentWhen: 'The password was changed or reset.',
    fields: ['to', 'userId', 'at', 'meta?', 'dedupeKey'],
    subject: 'Your password was changed',
    body: 'The password of your account was changed at {at}.\n\nIf this was not you, reset your password now and contact us.',
  },
  'account-exists': {
    sentWhen: 'Someone registered with an address that already has an account.',
    fields: ['to', 'userId', 'meta?', 'dedupeKey'],
    subject: 'Someone tried to sign up with your address',
    body: 'Someone tried to create an account with this email address, but you already have one.\n\nIf it was you, sign in instead, or reset your password if you forgot it. If it was not you, you can ignore this mail.',
  },
  lockout: {
    sentWhen: 'Failed sign-ins locked the account.',
    fields: ['to', 'userId', 'until', 'permanent?', 'meta?', 'dedupeKey'],
    subject: 'Sign-in to your account is paused',
    body: 'There were too many failed attempts to sign in to your account, so sign-in is paused until {until}.\n\nIf this was not you, someone may be guessing your password: once you can sign in, choose a new one.',
  },
  'password-breached': {
    sentWhen:
      'A correct password at login is on the breach list (`password.breachCheckAtLogin`); once a year at most per stored password hash.',
    fields: ['to', 'userId', 'meta?', 'dedupeKey'],
    subject: 'Choose a new password',
    body: 'The password you signed in with has appeared in a data breach on another site. Change it now, and do not use it anywhere else.',
  },
  'email-change-confirm': {
    sentWhen: 'An email change was asked for a free address; sent to the new address.',
    fields: ['to', 'userId', 'url?', 'code?', 'expiresAt', 'dedupeKey'],
    subject: 'Confirm your new email address',
    body: 'Enter this code to confirm your new email address: {code}\n\nOr open this link: {url}\n\nIt expires at {expiresAt}. If you did not ask for this change, ignore this mail.',
  },
  'email-change-in-use': {
    sentWhen: 'An email change named an address that already has an account; sent to that address.',
    fields: ['to', 'userId', 'dedupeKey'],
    subject: 'Someone tried to move an account to your address',
    body: 'Someone asked to change the email address of another account to this address, which already has an account. Nothing was changed. If it was you, you can ignore this mail.',
  },
  'email-changed': {
    sentWhen:
      'An email change was confirmed; sent to the address it replaced. With `uncertain` the store did not confirm the move: say the address may have been changed to {newEmail}, and keep the link.',
    fields: [
      'to',
      'userId',
      'newEmail',
      'at',
      'revertUrl',
      'revertExpiresAt',
      'uncertain?',
      'meta?',
      'dedupeKey',
    ],
    subject: 'Your email address was changed',
    body: 'The email address of your account was changed to {newEmail} at {at}.\n\nIf this was not you, open this link to undo it before {revertExpiresAt}: {revertUrl}',
  },
  'email-change-reverted': {
    sentWhen:
      'A revert link restored the address; every session ended and the password must be reset.',
    fields: ['to', 'userId', 'at', 'meta?', 'dedupeKey'],
    subject: 'Your email address was restored',
    body: 'Your email address was restored at {at}, and every session was signed out.\n\nReset your password to sign in again.',
  },
  'two-factor-enabled': {
    sentWhen: 'The two-factor plugin: a second factor was turned on.',
    fields: ['to', 'userId', 'at', 'meta?', 'dedupeKey'],
    subject: 'Two-step verification is on',
    body: 'Two-step verification was turned on for your account at {at}.\n\nIf this was not you, reset your password now and contact us.',
  },
  'two-factor-disabled': {
    sentWhen:
      'The two-factor plugin: the second factor was turned off, by the owner or by an admin reset.',
    fields: ['to', 'userId', 'at', 'reset?', 'meta?', 'dedupeKey'],
    subject: 'Two-step verification is off',
    body: 'Two-step verification was turned off for your account at {at}.\n\nIf this was not you, reset your password now, turn it back on and contact us.',
  },
  'recovery-code-used': {
    sentWhen: 'The two-factor plugin: a recovery code was spent.',
    fields: ['to', 'userId', 'remaining', 'at', 'meta?', 'dedupeKey'],
    subject: 'A recovery code was used',
    body: 'A recovery code was used to sign in to your account at {at}. Recovery codes left: {remaining}.\n\nIf this was not you, reset your password now and make new recovery codes.',
  },
  'provider-linked': {
    sentWhen:
      'The OAuth plugin: an identity provider was linked to an account that already had a sign-in method.',
    fields: ['to', 'userId', 'provider', 'at', 'meta?', 'dedupeKey'],
    subject: 'A sign-in method was added to your account',
    body: 'Sign-in with {provider} was linked to your account at {at}.\n\nIf this was not you, reset your password (or change it and sign out everywhere): that removes every linked provider.',
  },
  invitation: {
    sentWhen:
      'The invitations plugin: an invitation to a scope. No `userId`: the address may have no account.',
    fields: ['to', 'scope', 'inviterId', 'url', 'expiresAt', 'dedupeKey'],
    subject: 'You are invited',
    body: 'You are invited to join {scope}. Open this link to accept: {url}\n\nThe invitation expires at {expiresAt}. If you did not expect it, ignore this mail.',
  },
  'account-deletion-requested': {
    sentWhen:
      'The user asked to delete their account and a grace period applies: it is closed until it is deleted at `deleteAt`.',
    fields: ['to', 'userId', 'cancelUrl', 'deleteAt', 'meta?', 'dedupeKey'],
    subject: 'Your account will be deleted',
    body: 'Your account is closed and will be deleted at {deleteAt}. To keep it, open this link before then: {cancelUrl}\n\nIf you did not ask for this, open the link, then reset your password.',
  },
} as const satisfies { readonly [T in MailEventType]: MailEventEntry<T> });
