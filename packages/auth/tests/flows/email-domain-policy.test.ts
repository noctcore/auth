// `email.domainPolicy` through the real flows: the one decision applied at
// every door that introduces an address (sign-up, email change request,
// invitation create, accept and sign-up, a first OAuth sign-in), the doors it
// leaves alone (sign-in, reset, an OAuth sign-in to an existing account), the
// audit rows, `auth.admitsEmail`, and the startup refusals.
import { describe, expect, it, vi } from 'vitest';

import { AuthConfigError, sha256Hex, type EmailDomainPolicy, type Logger } from '../../src';
import { invitationApp } from '../invitations/setup';
import { oauthApp } from '../oauth/setup';
import { verifyAddress } from './email-change-support';
import { meta, NEW_PASSWORD, PASSWORD, settled, setup } from './setup';

const DENIED = {
  ok: false,
  code: 'email_domain_not_allowed',
  reason: 'email_domain_denied',
} as const;

/** A policy the test can change after startup, as an app does after an incident. */
function switchable() {
  const denied = new Set<string>();
  const domainPolicy: EmailDomainPolicy = (domain) => (denied.has(domain) ? 'deny' : 'allow');

  return { denied, domainPolicy };
}

describe('sign-up', () => {
  it('refuses a denied domain with the neutral code, writes nothing and mails nothing', async () => {
    const t = setup({ email: { domainPolicy: { deny: ['mailinator.com', '*.mailinator.com'] } } });

    for (const email of ['eve@mailinator.com', 'EVE@Mailinator.COM', 'eve@x.mailinator.com'])
      expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toEqual(DENIED);

    await settled();

    expect(t.mailer.sent).toEqual([]);
    expect(await t.stores.users.findCredentialByEmail('eve@mailinator.com' as never)).toBeNull();

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'register.refused',
      reason: 'email_domain_denied',
    });
  });

  it('lets an allowed domain in as before', async () => {
    const t = setup({ email: { domainPolicy: { allow: ['example.com'] } } });

    expect(
      await t.auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() }),
    ).toEqual({ ok: true, value: { session: null } });

    expect(
      await t.auth.register({ email: 'eve@example.org', password: PASSWORD, meta: meta() }),
    ).toEqual(DENIED);
  });

  it('answers a denied address the same whether or not it has an account, with revealExisting too', async () => {
    const { denied, domainPolicy } = switchable();
    const t = setup({ email: { domainPolicy }, registration: { revealExisting: true } });

    await t.signedInUser('ada@example.com');
    denied.add('example.com');

    const taken = await t.auth.register({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    const free = await t.auth.register({
      email: 'bob@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    expect(taken).toEqual(DENIED);
    expect(free).toEqual(DENIED);
  });
});

describe('the doors an existing address uses', () => {
  it('still signs in and resets an account whose domain is denied later', async () => {
    const { denied, domainPolicy } = switchable();
    const t = setup({ email: { domainPolicy } });

    await t.signedInUser('ada@example.com');
    denied.add('example.com');

    expect(
      await t.auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });

    expect(await t.auth.requestPasswordReset({ email: 'ada@example.com', meta: meta() })).toEqual({
      ok: true,
      value: undefined,
    });
  });
});

describe('email change', () => {
  it('refuses a denied new address before anything is issued or mailed', async () => {
    const t = setup({ email: { domainPolicy: { deny: ['mailinator.com'] } } });
    const { session } = await t.signedInUser('ada@example.com');
    const before = t.mailer.sent.length;

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'Ada@MAILINATOR.com', meta: meta() }),
    ).toEqual(DENIED);

    await settled();

    expect(t.mailer.sent.slice(before)).toEqual([]);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_failed',
      userId: session.userId,
      reason: 'email_domain_denied',
    });

    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'ada@example.org', meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('refuses a code confirm for a domain denied after the request, and spends the code', async () => {
    const { denied, domainPolicy } = switchable();
    const t = setup({ email: { domainPolicy } });
    const { session } = await t.signedInUser('ada@example.com');

    await t.auth.requestEmailChange({ session, newEmail: 'ada@new.example', meta: meta() });

    const code = t.mailer.last('email-change-confirm')?.code ?? '';

    denied.add('new.example');

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toEqual(DENIED);
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'email.change_failed',
      userId: session.userId,
      reason: 'email_domain_denied',
    });

    denied.clear();

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });
  });

  it('refuses a link confirm for a domain denied after the request', async () => {
    const { denied, domainPolicy } = switchable();
    const t = setup({ email: { domainPolicy }, emailChange: { kind: 'link' } });
    const { session } = await t.signedInUser('ada@example.com');

    await t.auth.requestEmailChange({ session, newEmail: 'ada@new.example', meta: meta() });

    const token = (t.mailer.last('email-change-confirm')?.url ?? '').split('#')[1] ?? '';

    denied.add('new.example');

    expect(await t.auth.confirmEmailChangeLink({ session, token, meta: meta() })).toEqual(DENIED);
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    denied.clear();

    expect(await t.auth.confirmEmailChangeLink({ session, token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');
  });

  it('a revert restores the old address even when its domain was denied since', async () => {
    const { denied, domainPolicy } = switchable();
    const t = setup({ email: { domainPolicy } });
    const { session } = await t.signedInUser('ada@old.example');

    await verifyAddress(t, session.userId);
    await t.auth.requestEmailChange({ session, newEmail: 'ada@new.example', meta: meta() });

    const code = t.mailer.last('email-change-confirm')?.code ?? '';

    expect(await t.auth.confirmEmailChangeCode({ session, code, meta: meta() })).toMatchObject({
      ok: true,
    });

    const revert = (t.mailer.last('email-changed')?.revertUrl ?? '').split('#')[1] ?? '';

    denied.add('old.example');

    expect(await t.auth.revertEmailChange({ token: revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@old.example');
  });
});

describe('invitations', () => {
  it('refuses to create one for a denied domain, and mails nothing', async () => {
    const t = invitationApp({}, { email: { domainPolicy: { deny: ['mailinator.com'] } } });
    const inviter = await t.user({ canInvite: true });
    const before = t.mailer.sent.length;

    expect(
      await t.auth.invitations.create({
        session: inviter.session,
        scope: 'org_1',
        email: 'eve@mailinator.com',
        meta: meta(),
      }),
    ).toEqual(DENIED);

    expect(t.mailer.sent.length).toBe(before);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'invitation.refused',
      userId: inviter.userId,
      reason: 'email_domain_denied',
    });
  });

  it('refuses to accept one whose domain was denied after it was sent, and leaves it unspent', async () => {
    const { denied, domainPolicy } = switchable();
    const t = invitationApp({}, { email: { domainPolicy } });
    const inviter = await t.user({ canInvite: true });
    const invitee = await t.user({ email: 'bob@partner.example' });
    const { token } = await t.invite(inviter, 'bob@partner.example');

    denied.add('partner.example');

    expect(
      await t.auth.invitations.accept({ session: invitee.session, token, meta: meta() }),
    ).toEqual(DENIED);

    expect(t.onAccept).not.toHaveBeenCalled();

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'invitation.refused',
      userId: invitee.userId,
      reason: 'email_domain_denied',
    });

    denied.clear();

    expect(
      await t.auth.invitations.accept({ session: invitee.session, token, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('refuses to accept without a session the same way, before the holder is looked up', async () => {
    const { denied, domainPolicy } = switchable();
    const t = invitationApp({ acceptWithoutSession: true }, { email: { domainPolicy } });
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'ghost@partner.example');

    denied.add('partner.example');

    expect(await t.auth.invitations.accept({ session: null, token, meta: meta() })).toEqual(DENIED);
    expect(t.audit.events.at(-1)).not.toHaveProperty('userId');
  });

  it('refuses to sign up through one whose domain was denied after it was sent, and leaves it unspent', async () => {
    const { denied, domainPolicy } = switchable();
    const t = invitationApp({}, { email: { domainPolicy } });
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'new@partner.example');

    denied.add('partner.example');

    expect(
      await t.auth.invitations.register({ token, password: NEW_PASSWORD, meta: meta() }),
    ).toEqual(DENIED);

    expect(await t.stores.users.findCredentialByEmail('new@partner.example' as never)).toBeNull();

    denied.clear();

    expect(
      await t.auth.invitations.register({ token, password: NEW_PASSWORD, meta: meta() }),
    ).toMatchObject({ ok: true });
  });
});

describe('an invitation stored with an address the normaliser refuses', () => {
  it('is left to the address checks, under rule lists too', async () => {
    const t = invitationApp({}, { email: { domainPolicy: { deny: ['mailinator.com'] } } });
    const inviter = await t.user({ canInvite: true });
    const invitee = await t.user({ email: 'bob@example.com' });
    const corrupt = 'c'.repeat(64);

    await t.store.create(
      {
        id: 'corrupt',
        hash: sha256Hex(corrupt),
        scope: 'org_1',
        email: 'not an address',
        inviterId: inviter.userId,
        payload: {},
        createdAt: t.clock.now(),
        expiresAt: t.clock.now() + 86_400_000,
      },
      t.clock.now(),
    );

    expect(
      await t.auth.invitations.accept({ session: invitee.session, token: corrupt, meta: meta() }),
    ).toMatchObject({ code: 'forbidden', reason: 'email_mismatch' });
  });
});

describe('a first sign-in through an OAuth provider', () => {
  it('creates no account for a denied domain', async () => {
    const app = await oauthApp({
      config: { email: { domainPolicy: { deny: ['mailinator.com'] } } },
    });

    app.idp.user('s', { email: 'eve@mailinator.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject(DENIED);
    expect(await app.stores.users.findCredentialByEmail('eve@mailinator.com' as never)).toBeNull();

    expect(app.audit.events.at(-1)).toMatchObject({
      type: 'oauth.failed',
      reason: 'email_domain_denied',
    });
  });

  it('still signs an existing account in, and links to one, whose domain is denied later', async () => {
    const { denied, domainPolicy } = switchable();
    const app = await oauthApp({ config: { email: { domainPolicy } }, plugin: { autoLink: true } });

    app.idp.user('new', { email: 'new@example.com', emailVerified: true });
    app.idp.user('linker', { email: 'ada@example.com', emailVerified: true });
    expect(await app.signIn('new')).toMatchObject({ ok: true });
    await app.passwordUser('ada@example.com');

    denied.add('example.com');

    expect(await app.signIn('new')).toMatchObject({ ok: true });
    expect(await app.signIn('linker')).toMatchObject({ ok: true });
  });
});

describe('auth.admitsEmail', () => {
  it('is the same decision for the app own doors: the normaliser, then the domain', () => {
    const t = setup({ email: { domainPolicy: { deny: ['*.example.com'] } } });

    expect(t.auth.admitsEmail('ada@example.com')).toBe(true);
    expect(t.auth.admitsEmail('ada@EU.Example.com')).toBe(false);
    expect(t.auth.admitsEmail('not an address')).toBe(false);
    expect(t.auth.admitsEmail(42)).toBe(false);
  });
});

describe('a policy function that fails', () => {
  it('denies and logs a fixed message through the app logger', async () => {
    const logger: Logger = { warn: vi.fn(), error: vi.fn() };

    const t = setup({
      logger,
      email: {
        domainPolicy: () => {
          throw new TypeError('lookup failed for ada@example.com');
        },
      },
    });

    expect(
      await t.auth.register({ email: 'ada@example.com', password: PASSWORD, meta: meta() }),
    ).toEqual(DENIED);

    expect(logger.error).toHaveBeenCalledWith('email.domainPolicy threw; refusing the address', {
      errorName: 'TypeError',
    });
  });
});

describe('startup', () => {
  it('refuses an invalid policy before anything runs', () => {
    expect(() => setup({ email: { domainPolicy: { deny: ['not a domain'] } } })).toThrow(
      AuthConfigError,
    );

    expect(() => setup({ email: { domainPolicy: { allow: [] } } })).toThrow(AuthConfigError);
  });

  it('resolves entries under the configured normaliser, so a Unicode entry works under unicode', async () => {
    const t = setup({
      email: { normalize: 'unicode', domainPolicy: { deny: ['xn--bcher-kva.de'] } },
    });

    expect(
      await t.auth.register({ email: 'zoë@BÜCHER.de', password: PASSWORD, meta: meta() }),
    ).toEqual(DENIED);
  });
});
