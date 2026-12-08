// Verifying the address by link (`emailVerification: 'link'`): the page the link
// opens spends nothing, and only the POST of its button does, and only from a
// signed-in session of the same account.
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

describe.skipIf(!servicesUp)('verify the address by link', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('verifylink', { emailVerification: 'link' });
  });

  afterAll(async () => {
    await app.stop();
  });

  /** Registers and signs in, without verifying. */
  async function unverified(label: string) {
    const email = app.newEmail(label);
    const client = await new Client(app.base).start();

    await client.request('POST', '/api/register', { email, password: PASSWORD });
    await client.request('POST', '/api/login', { email, password: PASSWORD });

    const mail = await waitForMail(app.mailer, 'verify-email', email);

    return { client, email, mail };
  }

  const verified = async (email: string) =>
    (await app.prisma.user.findUnique({ where: { email } }))?.emailVerified;

  it('spends the token on POST only, never on GET', async () => {
    const { client, email, mail } = await unverified('ada');

    // A link, not a code, with the token in the fragment.
    expect(mail.code).toBeUndefined();

    expect(new URL(mail.url ?? '').origin + new URL(mail.url ?? '').pathname).toBe(
      `${ORIGIN}/verify-email`,
    );

    const token = fragmentOf(mail.url);

    // A mail scanner fetching the link (the fragment is never sent) changes nothing.
    const page = await client.request('GET', '/verify-email');

    expect(page.status).toBe(200);
    expect(page.headers.get('referrer-policy')).toBe('no-referrer');
    expect(page.text).toContain('Verify my address');
    expect(await verified(email)).toBe(false);

    // A GET of the API route finds nothing to spend either.
    expect((await client.request('GET', `/api/verify-email/link?token=${token}`)).status).toBe(404);
    expect(await verified(email)).toBe(false);

    const before = client.cookies.get('session');

    expect(await client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 200,
      json: { verified: true },
    });

    expect(await verified(email)).toBe(true);
    expect(client.cookies.get('session')).not.toBe(before);

    expect((await client.request('GET', '/api/me')).json['user']).toMatchObject({
      emailVerified: true,
    });

    // Spent.
    expect(await client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 400,
      json: { error: { code: 'invalid_token' } },
    });
  });

  it('leaves the link unspent for a signed-out or other-account click', async () => {
    const { client, email, mail } = await unverified('bob');
    const token = fragmentOf(mail.url);

    const signedOut = await new Client(app.base).start();

    expect(await signedOut.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 401,
      json: { error: { code: 'session_expired' } },
    });

    const other = await unverified('mallory');

    expect(await other.client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 401,
    });

    expect(await verified(email)).toBe(false);

    // The account's own signed-in session still spends it.
    expect(await client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 200,
    });

    expect(await verified(email)).toBe(true);
  });
});
