// Two-factor end to end: enrolment with recovery codes, the login challenge
// (code, trusted device, recovery code), step-up before a device login is
// approved, and the settings that need a step-up (recovery codes, disable).
// The codes are real TOTP values; the app's clock is moved one 30-second step
// between uses, because a step is accepted once.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  PASSWORD,
  servicesUp,
  startApp,
  totp,
  waitForMail,
  type TestApp,
  type TestUser,
} from './support';

describe.skipIf(!servicesUp)('two-factor', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startApp('twofactor');
  });

  afterAll(async () => {
    await app.stop();
  });

  /** A code the app has not accepted yet: the next step of the moved clock. */
  function nextCode(secret: string): string {
    app.clock.advance(30_000);

    return totp(secret, app.clock.now());
  }

  /** Enrols and confirms a factor for a signed-in user, whose session then holds no step-up. */
  async function enable(user: TestUser) {
    const enrolled = await user.client.request('POST', '/api/2fa/enroll');
    const secret = String(enrolled.json['secret']);

    expect(enrolled.json['uri']).toMatch(/^otpauth:\/\/totp\//u);

    const confirmed = await user.client.request('POST', '/api/2fa/confirm', {
      code: nextCode(secret),
    });

    expect(confirmed.status).toBe(200);

    // Confirming leaves a step-up on the session. Signing the password in again
    // issues a fresh session that holds none, so the tests meet the prompt.
    expect(
      (await user.client.request('POST', '/api/reauthenticate', { password: PASSWORD })).status,
    ).toBe(200);

    return { secret, recoveryCodes: confirmed.json['recoveryCodes'] as string[] };
  }

  async function signIn(email: string) {
    const client = await new Client(app.base).start();
    const answer = await client.request('POST', '/api/login', { email, password: PASSWORD });

    return { client, answer };
  }

  it('enrols, challenges the login, and accepts a code, a trusted device and a recovery code', async () => {
    const ada = await app.signUp('ada');

    // A wrong code does not turn it on.
    await ada.client.request('POST', '/api/2fa/enroll');

    expect((await ada.client.request('POST', '/api/2fa/confirm', { code: '000000' })).status).toBe(
      403,
    );

    const { secret, recoveryCodes } = await enable(ada);

    expect(recoveryCodes).toHaveLength(10);

    expect((await ada.client.request('GET', '/api/2fa/status')).json['status']).toMatchObject({
      enabled: true,
    });

    // The secret is stored as ciphertext, never in the clear.
    const stored = await app.prisma.authTwoFactor.findUnique({ where: { userId: ada.id } });

    expect(stored?.secret).toMatch(/^v1\.k1\./u);
    expect(stored?.secret).not.toContain(secret);

    // Sign-in answers a challenge and no session.
    const first = await signIn(ada.email);

    expect(first.answer.json).toMatchObject({ challenge: expect.any(String) as string });
    expect(first.client.cookies.has('session')).toBe(false);

    const challenge = String(first.answer.json['challenge']);

    const wrong = await first.client.request('POST', '/api/login/second-factor', {
      challenge,
      code: '000000',
    });

    expect(wrong).toMatchObject({
      status: 403,
      json: { error: { code: 'invalid_second_factor' } },
    });

    const passed = await first.client.request('POST', '/api/login/second-factor', {
      challenge,
      code: nextCode(secret),
      remember_device: true,
    });

    expect(passed.status).toBe(200);
    expect(first.client.cookies.has('session')).toBe(true);
    expect((await first.client.request('GET', '/api/me')).status).toBe(200);

    // The remembered device skips the code next time: the challenge is finished with no proof.
    const trustedCookie = [...first.client.cookies.keys()].find((name) =>
      name.includes('two-factor'),
    );

    expect(trustedCookie).toBeDefined();

    const again = await new Client(app.base).start();

    again.cookies.set(trustedCookie ?? '', first.client.cookies.get(trustedCookie ?? '') ?? '');

    const challenged = await again.request('POST', '/api/login', {
      email: ada.email,
      password: PASSWORD,
    });

    expect(
      await again.request('POST', '/api/login/second-factor', {
        challenge: String(challenged.json['challenge']),
      }),
    ).toMatchObject({ status: 200 });

    // A recovery code works once.
    const recovery = recoveryCodes[0] ?? '';
    const third = await signIn(ada.email);

    expect(
      (
        await third.client.request('POST', '/api/login/second-factor', {
          challenge: String(third.answer.json['challenge']),
          recovery_code: recovery,
        })
      ).status,
    ).toBe(200);

    const fourth = await signIn(ada.email);

    expect(
      (
        await fourth.client.request('POST', '/api/login/second-factor', {
          challenge: String(fourth.answer.json['challenge']),
          recovery_code: recovery,
        })
      ).status,
    ).toBe(403);
  });

  it('asks for a step-up before a device login is approved', async () => {
    const bob = await app.signUp('bob');
    const { secret } = await enable(bob);
    const cli = new Client(app.base);

    const started = await cli.request(
      'POST',
      '/api/device/code',
      { client_id: 'example-cli', device_name: 'ci-runner', scope: 'repo:read' },
      { csrf: false },
    );

    const userCode = String(started.json['user_code']);
    const approve = { user_code: userCode, started_on_my_device: true };

    // The account has a factor: no code and no step-up, no key.
    expect(await bob.client.request('POST', '/api/device/approve', approve)).toMatchObject({
      status: 403,
      json: { error: { code: 'second_factor_required' } },
    });

    expect(
      await bob.client.request('POST', '/api/device/approve', {
        ...approve,
        second_factor: '000000',
      }),
    ).toMatchObject({ status: 403, json: { error: { code: 'invalid_second_factor' } } });

    // The step-up route proves the factor for a short window; the retry needs no code.
    expect(
      (await bob.client.request('POST', '/api/2fa/step-up', { code: nextCode(secret) })).status,
    ).toBe(200);

    expect(await bob.client.request('POST', '/api/device/approve', approve)).toMatchObject({
      status: 200,
      json: { approved: true },
    });

    // Or the code goes with the approval itself.
    const carol = await app.signUp('carol');
    const factor = await enable(carol);

    const second = await cli.request(
      'POST',
      '/api/device/code',
      { client_id: 'example-cli', device_name: 'laptop', scope: 'repo:read' },
      { csrf: false },
    );

    expect(
      await carol.client.request('POST', '/api/device/approve', {
        user_code: String(second.json['user_code']),
        started_on_my_device: true,
        second_factor: nextCode(factor.secret),
      }),
    ).toMatchObject({ status: 200, json: { approved: true } });
  });

  it('needs a step-up to change recovery codes or turn the factor off', async () => {
    const dana = await app.signUp('dana');
    const { secret, recoveryCodes } = await enable(dana);

    expect(await dana.client.request('POST', '/api/2fa/recovery-codes')).toMatchObject({
      status: 403,
      json: { error: { code: 'second_factor_required' } },
    });

    expect(await dana.client.request('POST', '/api/2fa/disable')).toMatchObject({ status: 403 });

    await dana.client.request('POST', '/api/2fa/step-up', { code: nextCode(secret) });

    const renewed = await dana.client.request('POST', '/api/2fa/recovery-codes');

    expect(renewed.status).toBe(200);
    expect(renewed.json['recoveryCodes']).toHaveLength(10);
    expect(renewed.json['recoveryCodes']).not.toContain(recoveryCodes[0]);

    expect(await dana.client.request('POST', '/api/2fa/disable')).toMatchObject({
      status: 200,
      json: { disabled: true },
    });

    // Back to a plain sign-in.
    const plain = await signIn(dana.email);

    expect(plain.client.cookies.has('session')).toBe(true);
    expect(plain.answer.json).not.toHaveProperty('challenge');
  });

  it('asks an account with a factor for a code to change the address, and to reset the password', async () => {
    const erin = await app.signUp('erin');
    const { secret } = await enable(erin);
    const next = app.newEmail('erin-new');

    expect(
      await erin.client.request('POST', '/api/email/change', { new_email: next }),
    ).toMatchObject({ status: 403, json: { error: { code: 'second_factor_required' } } });

    expect(
      (
        await erin.client.request('POST', '/api/email/change', {
          new_email: next,
          second_factor: nextCode(secret),
        })
      ).status,
    ).toBe(202);

    // A reset also needs the factor: the link alone does not change the password.
    const stranger = await new Client(app.base).start();

    await stranger.request('POST', '/api/password/forgot', { email: erin.email });

    const mail = await waitForMail(app.mailer, 'password-reset', erin.email);
    const token = new URL(mail.url).hash.slice(1);

    expect(
      await stranger.request('POST', '/api/password/reset', {
        token,
        password: 'a brand new password 123',
      }),
    ).toMatchObject({ status: 403, json: { error: { code: 'second_factor_required' } } });

    expect(
      (
        await stranger.request('POST', '/api/password/reset', {
          token,
          password: 'a brand new password 123',
          second_factor: nextCode(secret),
        })
      ).status,
    ).toBe(200);
  });
});
