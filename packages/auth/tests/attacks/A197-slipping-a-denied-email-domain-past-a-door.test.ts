// A197: slipping an address at a denied email domain past a door, or learning accounts from the refusal.
//
// The app denies a domain (a throwaway mail service, a domain after an
// incident) or allows only its own. An attacker tries to bring an address at
// that domain in through a door the rule forgot (an email change, an
// invitation, accepting an old invitation), or spells the domain another way
// (case, Unicode, punycode, a trailing dot or a full stop from another
// script, a subdomain, a lookalike name that
// only ends in the same letters), or uses the refusal itself as an oracle: a
// denied address that answers differently, or after different work, when it
// already has an account.
//
// Stopped by: shared/email-domains.ts (one decision on the domain the
//   configured normaliser produced; entries resolved through the same normaliser
//   and compared with the address's domain in one canonical spelling,
//   lowercase punycode without trailing dots (also the dot an ideographic or
//   fullwidth full stop becomes), whatever the normaliser keeps, and a domain
//   with no such spelling (the URL parser refuses it, an empty label) refused; `example.com`
//   matches only itself, `*.example.com` only its subdomains, by whole labels; a policy function that throws or
//   answers anything else denies), core/auth-core.ts (`parseNewEmail`, the
//   neutral `email_domain_not_allowed` decided before any lookup), flows/register.ts,
//   flows/email-change.ts (the request, and the confirm again), plugins/invitations/manage.ts and accept.ts (create,
//   accept with or without a session, sign-up through an invitation, the last
//   three checked again because the rule can change after create), and
//   plugins/oauth/linking.ts (an account a first OAuth sign-in would create).
//   Not covered: a subdomain the rule does not name (`*.` must be listed), a
//   domain written wholly in another script under the unicode policy (a
//   different domain), new throwaway domains the shipped list does not name,
//   and the app's own doors unless they ask `auth.admitsEmail`.
// Learn: Enumeration (/auth/learn/enumeration/)
import { describe, expect, it } from 'vitest';

import type { PasswordHasher } from '../../src';
import { plainHasher } from '../../src/testing';
import { invitationApp } from '../invitations/setup';
import { meta, NEW_PASSWORD, PASSWORD, recordStoreCalls, settled, setup } from './support';

const DENIED = {
  ok: false,
  code: 'email_domain_not_allowed',
  reason: 'email_domain_denied',
} as const;

/** A hasher that counts its hashes: the expensive step a sign-up does. */
function countingHashes() {
  const base = plainHasher();
  const counted = { hashes: 0 };

  const hasher: PasswordHasher = {
    ...base,
    hash: async (password) => (counted.hashes++, base.hash(password)),
  };

  return { hasher, counted };
}

describe('A197: slipping a denied email domain past a door', () => {
  describe('every door that introduces an address refuses it', () => {
    const policy = { deny: ['mailinator.com', '*.mailinator.com'] };

    it('sign-up', async () => {
      const t = setup({ email: { domainPolicy: policy } });

      expect(
        await t.auth.register({ email: 'eve@mailinator.com', password: PASSWORD, meta: meta() }),
      ).toEqual(DENIED);
    });

    it('an email change request', async () => {
      const t = setup({ email: { domainPolicy: policy } });
      const { session } = await t.signedInUser('eve@example.com');

      expect(
        await t.auth.requestEmailChange({ session, newEmail: 'eve@mailinator.com', meta: meta() }),
      ).toEqual(DENIED);
    });

    it('creating an invitation, and accepting or signing up through one sent before the rule', async () => {
      const denied = new Set<string>();

      const t = invitationApp(
        { acceptWithoutSession: true },
        { email: { domainPolicy: (domain) => (denied.has(domain) ? 'deny' : 'allow') } },
      );

      const inviter = await t.user({ canInvite: true });
      const holder = await t.user({ email: 'eve@mailinator.com' });
      const forAccount = await t.invite(inviter, 'eve@mailinator.com', 'org_1');
      const forSignUp = await t.invite(inviter, 'new@mailinator.com', 'org_2');

      denied.add('mailinator.com');

      expect(
        await t.auth.invitations.create({
          session: inviter.session,
          scope: 'org_3',
          email: 'eve@mailinator.com',
          meta: meta(),
        }),
      ).toEqual(DENIED);

      expect(
        await t.auth.invitations.accept({
          session: holder.session,
          token: forAccount.token,
          meta: meta(),
        }),
      ).toEqual(DENIED);

      expect(
        await t.auth.invitations.accept({ session: null, token: forAccount.token, meta: meta() }),
      ).toEqual(DENIED);

      expect(
        await t.auth.invitations.register({
          token: forSignUp.token,
          password: NEW_PASSWORD,
          meta: meta(),
        }),
      ).toEqual(DENIED);

      expect(t.onAccept).not.toHaveBeenCalled();
    });
  });

  describe('another spelling of the domain does not get past the rule', () => {
    it.each([
      ['upper case', 'eve@MAILINATOR.COM'],
      ['mixed case and whitespace', '  Eve@MailInator.Com  '],
      ['a subdomain under a wildcard rule', 'eve@a.b.MAILINATOR.com'],
    ])('%s is the same domain (standard policy)', async (_, email) => {
      const t = setup({
        email: { domainPolicy: { deny: ['mailinator.com', '*.mailinator.com'] } },
      });

      expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toEqual(DENIED);
    });

    it.each([
      ['a trailing dot', 'eve@mailinator.com.'],
      ['two trailing dots', 'eve@mailinator.com..'],
      ['a Unicode spelling under the standard policy', 'eve@mäilinator.com'],
      ['a fullwidth letter', 'eve@ｍailinator.com'],
      ['a percent escape', 'eve@mailinator%2Ecom'],
    ])('%s is refused as an address, never let in', async (_, email) => {
      const t = setup({ email: { domainPolicy: { deny: ['mailinator.com'] } } });

      expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toMatchObject({
        ok: false,
        code: 'invalid_email',
      });
    });

    it.each([
      ['an ideographic full stop', 'eve@mailinator.com\u3002'],
      ['a fullwidth full stop', 'eve@mailinator.com\uFF0E'],
      ['a halfwidth ideographic full stop', 'eve@mailinator.com\uFF61'],
      ['a dot and a soft hyphen', 'eve@mailinator.com.\u00AD'],
      ['a subdomain and an ideographic full stop', 'eve@mail.mailinator.com\u3002'],
      ['upper case', 'eve@MAILINATOR.COM'],
      ['a bad punycode label and a middle ideographic full stop', 'eve@xn--zz.mailinator\u3002com'],
      [
        'a right-to-left letter and a trailing ideographic full stop',
        'eve@\u05D0a.mailinator.com\u3002',
      ],
    ])(
      '%s is the same domain under a custom normaliser that keeps it as typed',
      async (_, email) => {
        const t = setup({
          email: {
            normalize: (value) =>
              /^[^\s@,;:<>()"\\[\]]+@[^\s@,;:<>()"\\[\]]+$/u.test(value) ? value : null,
            domainPolicy: { deny: ['mailinator.com', '*.mailinator.com'] },
          },
        });

        expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toEqual(DENIED);
      },
    );

    it('under the unicode policy, composed, decomposed and upper-case spellings and a punycode rule are one domain', async () => {
      const t = setup({
        email: { normalize: 'unicode', domainPolicy: { deny: ['xn--bcher-kva.de'] } },
      });

      for (const email of ['eve@bücher.de', 'eve@bücher.de', 'EVE@BÜCHER.DE', 'EVE@BÜCHER.DE'])
        expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toEqual(DENIED);

      // The punycode spelling and a lookalike from another script are not
      // addresses under this policy (A090).
      for (const email of ['eve@xn--bcher-kva.de', 'eve@büсher.de'])
        expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toMatchObject({
          code: 'invalid_email',
        });
    });

    it('under the standard policy, a Unicode rule matches the punycode spelling in any case', async () => {
      const t = setup({ email: { domainPolicy: { deny: ['bücher.de'] } } });

      for (const email of ['eve@xn--bcher-kva.de', 'EVE@XN--BCHER-KVA.DE'])
        expect(await t.auth.register({ email, password: PASSWORD, meta: meta() })).toEqual(DENIED);
    });
  });

  describe('subdomain tricks against an allow list', () => {
    const allowOnly = (allow: string[]) => setup({ email: { domainPolicy: { allow } } });

    const outcome = async (t: ReturnType<typeof allowOnly>, email: string) =>
      (await t.auth.register({ email, password: PASSWORD, meta: meta() })).ok;

    it('an exact rule lets in only that domain', async () => {
      const t = allowOnly(['allowed.com']);

      expect(await outcome(t, 'a@allowed.com')).toBe(true);
      expect(await outcome(t, 'a@evil.com.allowed.com')).toBe(false);
      expect(await outcome(t, 'a@allowed.com.evil.com')).toBe(false);
      expect(await outcome(t, 'a@evilallowed.com')).toBe(false);
      expect(await outcome(t, 'a@allowed.co')).toBe(false);
    });

    it('a wildcard rule lets in real subdomains only, by whole labels', async () => {
      const t = allowOnly(['*.allowed.com']);

      // A real subdomain: whoever runs allowed.com decides what lives under it.
      expect(await outcome(t, 'a@evil.com.allowed.com')).toBe(true);
      expect(await outcome(t, 'a@allowed.com')).toBe(false);
      expect(await outcome(t, 'a@allowed.com.evil.com')).toBe(false);
      expect(await outcome(t, 'a@evilallowed.com')).toBe(false);
      expect(await outcome(t, 'a@x.evilallowed.com')).toBe(false);
    });
  });

  describe('the refusal is not an oracle', () => {
    it('sign-up: the same answer, store calls and hashing with or without an account, and as an invalid address', async () => {
      const denied = new Set<string>();
      const { hasher, counted } = countingHashes();

      const t = setup({
        password: { hasher, breachCheck: false },
        registration: { revealExisting: true },
        email: { domainPolicy: (domain) => (denied.has(domain) ? 'deny' : 'allow') },
      });

      await t.signedInUser('ada@example.com');
      await settled();
      denied.add('example.com');

      const { calls } = recordStoreCalls(t.stores);

      const trace = async (email: string) => {
        calls.length = 0;
        counted.hashes = 0;

        const answer = await t.auth.register({ email, password: PASSWORD, meta: meta() });

        await settled();

        return { answer, calls: [...calls], hashes: counted.hashes, mails: t.mailer.sent.length };
      };

      const taken = await trace('ada@example.com');
      const free = await trace('ghost@example.com');
      const invalid = await trace('not an address');

      expect(taken.answer).toEqual(DENIED);
      expect(free).toEqual(taken);
      expect(taken.hashes).toBe(0);
      expect(invalid.calls).toEqual(taken.calls);
      expect(invalid.hashes).toBe(taken.hashes);
    });

    it('email change: the same answer and store calls for a taken and a free denied address, and as an invalid one', async () => {
      const denied = new Set<string>();

      const t = setup({
        email: { domainPolicy: (domain) => (denied.has(domain) ? 'deny' : 'allow') },
      });

      const { session } = await t.signedInUser('eve@example.org');

      await t.signedInUser('ada@example.com', '198.51.100.2');
      await settled();
      denied.add('example.com');

      const { calls } = recordStoreCalls(t.stores);
      const before = t.mailer.sent.length;

      const trace = async (newEmail: string) => {
        calls.length = 0;

        const answer = await t.auth.requestEmailChange({ session, newEmail, meta: meta() });

        return { answer, calls: [...calls] };
      };

      const taken = await trace('ada@example.com');
      const free = await trace('ghost@example.com');
      const invalid = await trace('not an address');

      expect(taken.answer).toEqual(DENIED);
      expect(free).toEqual(taken);
      expect(invalid.calls).toEqual(taken.calls);

      await settled();

      expect(t.mailer.sent.length).toBe(before);
    });

    it('invitations: the same answer and store calls with or without an account, accepting included', async () => {
      const denied = new Set<string>();

      const t = invitationApp(
        { acceptWithoutSession: true },
        { email: { domainPolicy: (domain) => (denied.has(domain) ? 'deny' : 'allow') } },
      );

      const inviter = await t.user({ canInvite: true });

      await t.user({ email: 'ada@partner.example' });

      const forTaken = await t.invite(inviter, 'ada@partner.example', 'org_1');
      const forFree = await t.invite(inviter, 'ghost@partner.example', 'org_1');

      denied.add('partner.example');

      const { calls } = recordStoreCalls(t.stores);
      const invitationCalls: string[] = [];

      for (const method of ['create', 'findByHash', 'consume', 'revoke', 'listByScope'] as const) {
        const original = t.store[method].bind(t.store) as (...args: unknown[]) => unknown;

        (t.store as unknown as Record<string, unknown>)[method] = (...args: unknown[]) => (
          invitationCalls.push(`invitations.${method}`),
          original(...args)
        );
      }

      const trace = async (run: () => Promise<unknown>) => {
        calls.length = 0;
        invitationCalls.length = 0;

        const answer = await run();

        return { answer, calls: [...calls, ...invitationCalls] };
      };

      const create = (email: string) => () =>
        t.auth.invitations.create({
          session: inviter.session,
          scope: 'org_2',
          email,
          meta: meta(),
        });

      const accept = (token: string) => () =>
        t.auth.invitations.accept({ session: null, token, meta: meta() });

      const signUp = (token: string) => () =>
        t.auth.invitations.register({ token, password: NEW_PASSWORD, meta: meta() });

      const createdTaken = await trace(create('ada@partner.example'));
      const createdFree = await trace(create('ghost@partner.example'));
      const createdInvalid = await trace(create('not an address'));

      expect(createdTaken.answer).toEqual(DENIED);
      expect(createdFree).toEqual(createdTaken);
      expect(createdInvalid.calls).toEqual(createdTaken.calls);

      const acceptedTaken = await trace(accept(forTaken.token));
      const acceptedFree = await trace(accept(forFree.token));

      expect(acceptedTaken.answer).toEqual(DENIED);
      expect(acceptedFree).toEqual(acceptedTaken);

      const signedUpTaken = await trace(signUp(forTaken.token));
      const signedUpFree = await trace(signUp(forFree.token));

      expect(signedUpTaken.answer).toEqual(DENIED);
      expect(signedUpFree).toEqual(signedUpTaken);
    });
  });
});
