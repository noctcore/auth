// A211: burning a mailed reset or email change link through the code path
// (`passwordReset.kind: 'link'`, `emailChange.kind: 'link'`).
//
// In `link` mode the token row holds a SHA-256 of the link token, so no code
// can ever match it. But a code check filed under the same purpose and user
// id still counted every wrong code against that row, and at `maxAttempts`
// removed it, and with it the user's mailed link. `verifyPasswordResetCode`
// needs no session (anyone who knows an address can call it); the email change
// code check needs the account's own session.
//
// Stopped by: flows/password-reset.ts (`verifyPasswordResetCode`) and
//   flows/email-change.ts (`confirmEmailChangeCode`): in `link` mode the code
//   is checked as for no account (the same HMAC and the same store lookup,
//   under an id no user can have), then refused as an unknown code; the link
//   row is never read, counted or removed.
// Learn: Password reset and account recovery (/auth/learn/password-reset/)
import { describe, expect, it } from 'vitest';

import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import {
  codeFor,
  EMAIL,
  linkFor,
  meta,
  NEW_PASSWORD,
  queued,
  recordStoreCalls,
  setup,
  tokenOf,
} from './support';

const NEW = 'ada.new@example.com';

const tokenCalls = (calls: string[]) => calls.filter((c) => c.startsWith('tokens.'));

describe('A211: guessing a mailed link through the code path', () => {
  describe('password reset', () => {
    it('leaves the link usable after more wrong codes than the attempt cap allows', async () => {
      const t = queued({ passwordReset: { maxAttempts: 2 } });

      await t.auth.register({ email: EMAIL, password: 'unused-password-1', meta: meta() });
      const token = await linkFor(t);

      for (let i = 0; i < 4; i += 1) {
        const result = await t.auth.verifyPasswordResetCode({
          email: EMAIL,
          code: String(i).repeat(8),
          meta: meta(`198.51.100.${i + 1}`),
        });

        expect(result).toMatchObject({ ok: false, code: 'invalid_token' });
      }

      const user = await t.stores.users.findCredentialByEmail(EMAIL as never);
      const row = await t.stores.tokens.findByUser(TOKEN_PURPOSE.passwordReset, user?.id ?? '');

      expect(row).not.toBeNull();
      expect(row?.attempts).toBe(0);

      const reset = await t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

      expect(reset.ok).toBe(true);
    });

    it('refuses with the result and the audit event of an unknown code', async () => {
      const t = queued();

      await t.auth.register({ email: EMAIL, password: 'unused-password-1', meta: meta() });
      await linkFor(t);

      const refused = await t.auth.verifyPasswordResetCode({
        email: EMAIL,
        code: '12345678',
        meta: meta(),
      });

      const stranger = await t.auth.verifyPasswordResetCode({
        email: 'nobody@example.com',
        code: '12345678',
        meta: meta(),
      });

      expect(refused).toEqual(stranger);
      expect(refused).toMatchObject({ ok: false, code: 'invalid_token' });

      const failed = t.audit.events.filter((e) => e.type === 'password.reset_code_failed');

      expect(failed).toHaveLength(2);
      expect(failed[0]).toMatchObject({ reason: 'unknown' });
      expect(failed[0]).not.toHaveProperty('userId');
    });

    it('makes the same token store round trips as a code check for an account with no code outstanding', async () => {
      const traces = [];

      for (const kind of ['code', 'link'] as const) {
        const t = queued({ passwordReset: { kind } });

        await t.auth.register({ email: EMAIL, password: 'unused-password-1', meta: meta() });

        // code mode: nothing requested, so no code is outstanding. link mode: a link is.
        if (kind === 'link') await linkFor(t);

        const { calls } = recordStoreCalls(t.stores);

        await t.auth.verifyPasswordResetCode({ email: EMAIL, code: '12345678', meta: meta() });

        traces.push(tokenCalls(calls));
      }

      expect(traces[0]).toEqual(['tokens.findByUser']);
      expect(traces[1]).toEqual(traces[0]);
    });

    it('still counts wrong codes against a code in code mode', async () => {
      const t = queued({ passwordReset: { kind: 'code', maxAttempts: 2 } });

      await t.auth.register({ email: EMAIL, password: 'unused-password-1', meta: meta() });
      const code = await codeFor(t);
      const user = await t.stores.users.findCredentialByEmail(EMAIL as never);

      await t.auth.verifyPasswordResetCode({ email: EMAIL, code: '00000000', meta: meta() });

      const row = await t.stores.tokens.findByUser(TOKEN_PURPOSE.passwordReset, user?.id ?? '');

      expect(row?.attempts).toBe(1);
      expect(code).toMatch(/^\d{8}$/u);
    });
  });

  describe('email change', () => {
    const changeApp = (kind: 'code' | 'link', extra: Record<string, unknown> = {}) =>
      setup({ emailChange: { kind, ...extra } as never });

    it('leaves the link usable after more wrong codes than the attempt cap allows', async () => {
      const t = changeApp('link', { maxAttempts: 2 });
      const { session } = await t.signedInUser();

      await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

      const token = tokenOf(t.mailer.last('email-change-confirm')?.url);

      for (let i = 0; i < 4; i += 1) {
        const result = await t.auth.confirmEmailChangeCode({
          session,
          code: String(i).repeat(8),
          meta: meta(),
        });

        expect(result).toMatchObject({ ok: false, code: 'invalid_token' });
      }

      const row = await t.stores.tokens.findByUser(TOKEN_PURPOSE.emailChange, session.userId);

      expect(row).not.toBeNull();
      expect(row?.attempts).toBe(0);

      const confirmed = await t.auth.confirmEmailChangeLink({ token, session, meta: meta() });

      expect(confirmed.ok).toBe(true);
      expect((await t.stores.users.findById(session.userId))?.email).toBe(NEW);
    });

    it('refuses with the result and the audit event of an unknown code', async () => {
      const t = changeApp('link');
      const { session } = await t.signedInUser();
      const reference = changeApp('code');
      const { session: other } = await reference.signedInUser();

      await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

      const refused = await t.auth.confirmEmailChangeCode({
        session,
        code: '12345678',
        meta: meta(),
      });

      const unknown = await reference.auth.confirmEmailChangeCode({
        session: other,
        code: '12345678',
        meta: meta(),
      });

      expect(refused).toEqual(unknown);
      expect(refused).toMatchObject({ ok: false, code: 'invalid_token' });

      const failed = (app: ReturnType<typeof setup>) =>
        app.audit.events.filter((e) => e.type === 'email.change_failed');

      expect(failed(t).at(-1)).toMatchObject({ reason: 'email_change_unknown' });
      expect(failed(t).at(-1)).not.toHaveProperty('userId');
    });

    it('makes the same token store round trips as a code check for an account with no code outstanding', async () => {
      const traces = [];

      for (const kind of ['code', 'link'] as const) {
        const t = changeApp(kind);
        const { session } = await t.signedInUser();

        // code mode: nothing requested, so no code is outstanding. link mode: a link is.
        if (kind === 'link')
          await t.auth.requestEmailChange({ session, newEmail: NEW, meta: meta() });

        const { calls } = recordStoreCalls(t.stores);

        await t.auth.confirmEmailChangeCode({ session, code: '12345678', meta: meta() });

        traces.push(tokenCalls(calls));
      }

      expect(traces[0]).toEqual(['tokens.findByUser']);
      expect(traces[1]).toEqual(traces[0]);
    });
  });
});
