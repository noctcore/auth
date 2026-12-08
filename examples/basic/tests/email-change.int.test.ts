// Email change end to end: a code to the new address, every other session
// ended on confirmation, and the revert link mailed to the old address, whose
// page spends nothing until its button posts the token from the fragment.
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

describe.skipIf(!servicesUp)('email change', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('emailchange');
  });

  afterAll(async () => {
    await app.stop();
  });

  const emailOf = async (id: string) =>
    (await app.prisma.user.findUnique({ where: { id } }))?.email;

  it('confirms with a code, signs out the other sessions, and reverts from the old address', async () => {
    const ada = await app.signUp('ada');
    const newAddress = app.newEmail('ada-new');

    // A second device, signed in.
    const phone = await new Client(app.base).start();

    await phone.request('POST', '/api/login', { email: ada.email, password: PASSWORD });
    expect((await phone.request('GET', '/api/me')).status).toBe(200);

    // The code is mailed to the new address only.
    expect(
      await ada.client.request('POST', '/api/email/change', { new_email: newAddress }),
    ).toMatchObject({ status: 202, json: { expiresAt: expect.any(Number) as number } });

    const confirm = await waitForMail(app.mailer, 'email-change-confirm', newAddress);

    expect(confirm.code).toMatch(/^\d{8}$/u);
    expect(await emailOf(ada.id)).toBe(ada.email);

    expect(
      await ada.client.request('POST', '/api/email/change/confirm', { code: '00000000' }),
    ).toMatchObject({ status: 400 });

    const confirmed = await ada.client.request('POST', '/api/email/change/confirm', {
      code: confirm.code,
    });

    expect(confirmed).toMatchObject({ status: 200, json: { changed: true } });
    expect(await emailOf(ada.id)).toBe(newAddress);

    // This session was re-issued; the other device is signed out.
    expect((await ada.client.request('GET', '/api/me')).json['user']).toMatchObject({
      email: newAddress,
    });

    expect((await phone.request('GET', '/api/me')).status).toBe(401);

    // The old address is told, with a revert link whose token is in the fragment.
    const changed = await waitForMail(app.mailer, 'email-changed', ada.email);
    const link = new URL(changed.revertUrl);

    expect(link.origin + link.pathname).toBe(`${ORIGIN}/revert-email-change`);
    expect(link.search).toBe('');

    const token = fragmentOf(changed.revertUrl);
    const owner = await new Client(app.base).start();

    // The page spends nothing.
    const page = await owner.request('GET', '/revert-email-change');

    expect(page.status).toBe(200);
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(await emailOf(ada.id)).toBe(newAddress);

    expect(
      (await owner.request('POST', '/api/email/change/revert', { token: 'nope' })).status,
    ).toBe(400);

    expect(await owner.request('POST', '/api/email/change/revert', { token })).toMatchObject({
      status: 200,
      json: { reverted: true, next: 'POST /api/password/forgot' },
    });

    expect(await emailOf(ada.id)).toBe(ada.email);

    // Reverting also removes the password: the account comes back through a reset.
    const login = await new Client(app.base).start();

    expect(
      (await login.request('POST', '/api/login', { email: ada.email, password: PASSWORD })).status,
    ).toBe(401);

    // And it works once.
    expect((await owner.request('POST', '/api/email/change/revert', { token })).status).toBe(400);
  });

  it('needs a fresh session and answers the same for an address that is taken', async () => {
    const bob = await app.signUp('bob');
    const taken = await app.signUp('taken');

    // The same 202 whether or not the address has an account; no code reaches the taker's mail.
    expect(
      await bob.client.request('POST', '/api/email/change', { new_email: taken.email }),
    ).toMatchObject({ status: 202 });

    await waitForMail(app.mailer, 'email-change-in-use', taken.email);

    expect(await emailOf(bob.id)).toBe(bob.email);

    // Signed out: nothing.
    const stranger = await new Client(app.base).start();

    expect(
      (await stranger.request('POST', '/api/email/change', { new_email: app.newEmail('z') }))
        .status,
    ).toBe(401);

    // After the freshness window, the password is asked for again.
    app.clock.advance(11 * 60_000);

    expect(
      await bob.client.request('POST', '/api/email/change', { new_email: app.newEmail('late') }),
    ).toMatchObject({ status: 403, json: { error: { code: 'fresh_auth_required' } } });

    expect(
      (await bob.client.request('POST', '/api/reauthenticate', { password: PASSWORD })).status,
    ).toBe(200);

    expect(
      (await bob.client.request('POST', '/api/email/change', { new_email: app.newEmail('later') }))
        .status,
    ).toBe(202);
  });
});
