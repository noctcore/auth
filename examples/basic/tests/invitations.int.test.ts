// Invitations end to end, on top of the membership routes: who may invite with
// which role, the mailed fragment link, joining with an existing account or by
// creating one, and withdrawing an invitation.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  fragmentOf,
  ORIGIN,
  PASSWORD,
  servicesUp,
  startApp,
  waitForMail,
  type TestApp,
} from './support';

describe.skipIf(!servicesUp)('invitations', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('invite');
  });

  afterAll(async () => {
    await app.stop();
  });

  const role = async (scope: string, userId: string) =>
    (await app.prisma.authMember.findUnique({ where: { scope_userId: { scope, userId } } }))?.role;

  it('lets an owner invite, mails a fragment link, and seats a new account with the invited role', async () => {
    const owner = await app.signUp('owner');
    const org = (await owner.client.request('POST', '/api/orgs')).json['orgId'] as string;
    const invited = app.newEmail('newcomer');

    const created = await owner.client.request('POST', `/api/orgs/${org}/invitations`, {
      email: invited,
      role: 'admin',
    });

    expect(created.status).toBe(202);
    expect(created.json['invitation']).toMatchObject({ scope: org, email: invited });
    expect(JSON.stringify(created.json)).not.toContain('#');

    const mail = await waitForMail(app.mailer, 'invitation', invited);
    const link = new URL(mail.url);

    // The token is in the fragment, never in the path or the query.
    expect(link.origin + link.pathname).toBe(`${ORIGIN}/invite`);
    expect(link.search).toBe('');

    const token = fragmentOf(mail.url);

    // The same address again: one invitation per address and scope, nothing more sent.
    expect(
      (
        await owner.client.request('POST', `/api/orgs/${org}/invitations`, {
          email: invited,
          role: 'admin',
        })
      ).json['invitation'],
    ).toBeNull();

    const listed = await owner.client.request('GET', `/api/orgs/${org}/invitations`);

    expect(listed.json['invitations']).toHaveLength(1);

    // The page the link opens spends nothing.
    const newcomer = await new Client(app.base).start();
    const page = await newcomer.request('GET', '/invite');

    expect(page.status).toBe(200);
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.text).toContain('Create an account and join');

    expect(
      (
        await newcomer.request('POST', '/api/invitations/register', {
          token: 'nope',
          password: PASSWORD,
        })
      ).status,
    ).toBe(400);

    const joined = await newcomer.request('POST', '/api/invitations/register', {
      token,
      password: PASSWORD,
    });

    expect(joined).toMatchObject({ status: 200, json: { scope: org } });
    expect(newcomer.cookies.has('session')).toBe(true);

    const me = await newcomer.request('GET', '/api/me');

    expect(me.json['user']).toMatchObject({ email: invited, emailVerified: true });
    expect(await role(org, (me.json['user'] as { id: string }).id)).toBe('admin');

    // Spent.
    expect(
      (await newcomer.request('POST', '/api/invitations/register', { token, password: PASSWORD }))
        .status,
    ).toBe(400);
  });

  it('seats an existing account that is signed in with the invited address', async () => {
    const owner = await app.signUp('owner2');
    const org = (await owner.client.request('POST', '/api/orgs')).json['orgId'] as string;
    const guest = await app.signUp('guest');
    const other = await app.signUp('other');

    await owner.client.request('POST', `/api/orgs/${org}/invitations`, {
      email: guest.email,
      role: 'member',
    });

    const token = fragmentOf((await waitForMail(app.mailer, 'invitation', guest.email)).url);

    // Another signed-in account cannot use it.
    expect((await other.client.request('POST', '/api/invitations/accept', { token })).status).toBe(
      403,
    );

    expect(await role(org, other.id)).toBeUndefined();

    // Signed out, accept does nothing.
    const stranger = await new Client(app.base).start();

    expect((await stranger.request('POST', '/api/invitations/accept', { token })).status).toBe(401);

    expect(await guest.client.request('POST', '/api/invitations/accept', { token })).toMatchObject({
      status: 200,
      json: { scope: org },
    });

    expect(await role(org, guest.id)).toBe('member');
  });

  it('keeps invitations inside the role ceiling and lets them be withdrawn', async () => {
    const owner = await app.signUp('owner3');
    const org = (await owner.client.request('POST', '/api/orgs')).json['orgId'] as string;
    const adminUser = await app.signUp('admin3');
    const member = await app.signUp('member3');

    for (const [user, seat] of [
      [adminUser, 'admin'],
      [member, 'member'],
    ] as const) {
      const email = user.email;

      await owner.client.request('POST', `/api/orgs/${org}/invitations`, { email, role: seat });

      const token = fragmentOf((await waitForMail(app.mailer, 'invitation', email)).url);

      await user.client.request('POST', '/api/invitations/accept', { token });
    }

    // A member invites nobody.
    expect(
      (
        await member.client.request('POST', `/api/orgs/${org}/invitations`, {
          email: app.newEmail('x'),
          role: 'member',
        })
      ).status,
    ).toBe(403);

    // An admin may invite a member, never an owner, and never a role the app does not know.
    for (const [seat, status] of [
      ['member', 202],
      ['owner', 403],
      ['superuser', 403],
    ] as const) {
      expect(
        (
          await adminUser.client.request('POST', `/api/orgs/${org}/invitations`, {
            email: app.newEmail(seat),
            role: seat,
          })
        ).status,
      ).toBe(status);
    }

    // Someone outside the organisation cannot list or invite either.
    const outsider = await app.signUp('outsider');

    expect((await outsider.client.request('GET', `/api/orgs/${org}/invitations`)).status).toBe(403);

    // Withdrawing one: the link then fails.
    const doomed = app.newEmail('doomed');

    const made = await owner.client.request('POST', `/api/orgs/${org}/invitations`, {
      email: doomed,
      role: 'member',
    });

    const id = (made.json['invitation'] as { id: string }).id;
    const token = fragmentOf((await waitForMail(app.mailer, 'invitation', doomed)).url);

    expect(
      await owner.client.request('DELETE', `/api/orgs/${org}/invitations/${id}`),
    ).toMatchObject({
      status: 200,
      json: { revoked: true },
    });

    const late = await new Client(app.base).start();

    expect(
      (await late.request('POST', '/api/invitations/register', { token, password: PASSWORD }))
        .status,
    ).toBe(400);
  });
});
