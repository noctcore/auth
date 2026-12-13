// Verifying the address by code or by link from one mail (`emailVerification:
// 'both'`): the mail carries both, either one verifies, and spending one
// spends the other.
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

describe.skipIf(!servicesUp)('verify the address by code or by link', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('verifyboth', { emailVerification: 'both' });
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

    return { client, email, mail, token: fragmentOf(mail.url), code: mail.code ?? '' };
  }

  const verified = async (email: string) =>
    (await app.prisma.user.findUnique({ where: { email } }))?.emailVerified;

  it('mails a code and a link in one mail', async () => {
    const { mail, token, code } = await unverified('ada');

    expect(code).toMatch(/^\d{8}$/u);

    expect(new URL(mail.url ?? '').origin + new URL(mail.url ?? '').pathname).toBe(
      `${ORIGIN}/verify-email`,
    );

    expect(token).toMatch(/^[0-9a-f]{64}$/u);
  });

  it('verifies by the code, and the link is spent with it', async () => {
    const { client, email, token, code } = await unverified('bob');

    expect(await client.request('POST', '/api/verify-email', { code })).toMatchObject({
      status: 200,
      json: { verified: true },
    });

    expect(await verified(email)).toBe(true);

    expect(await client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 400,
      json: { error: { code: 'invalid_token' } },
    });
  });

  it('verifies by the link, and the code is spent with it', async () => {
    const { client, email, token, code } = await unverified('cy');

    expect(await client.request('POST', '/api/verify-email/link', { token })).toMatchObject({
      status: 200,
      json: { verified: true },
    });

    expect(await verified(email)).toBe(true);

    expect(await client.request('POST', '/api/verify-email', { code })).toMatchObject({
      status: 400,
      json: { error: { code: 'invalid_token' } },
    });
  });

  it('verifies once when the code and the link race on the real stores', async () => {
    const { client, email, token, code } = await unverified('dee');

    const results = await Promise.all([
      client.request('POST', '/api/verify-email', { code }),
      client.request('POST', '/api/verify-email/link', { token }),
    ]);

    // The loser finds the verification spent, or its session already ended by
    // the winner's revocation: either way it is refused.
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 400 || r.status === 401)).toHaveLength(1);
    expect(await verified(email)).toBe(true);
  });
});
