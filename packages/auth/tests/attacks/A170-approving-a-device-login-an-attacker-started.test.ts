// A170: approving a device login an attacker started (consent phishing).
//
// The attacker starts a login on their own machine and sends the victim the
// user code with a pretext ("enter this code to keep your account active").
// The victim is signed in, fresh and holds their second factor: every check
// that guards an account passes, and the attacker's CLI receives a
// credential to the victim's account. Nothing the server knows tells the
// two apart, so the defence is what the victim is shown and has to say.
//
// Stopped by: plugins/device-code/approve.ts (approval needs the explicit
//   `startedOnMyDevice: true`, a literal `true`, so a page that forgot to ask
//   approves nothing; the approval screen data names the client, the device
//   name, where the login started and whether that is this address),
//   plugins/device-code/start.ts (no `verification_uri_complete`: the code
//   is never in a link, so a phishing link cannot carry a prefilled
//   approval), plugins/device-code/runtime.ts (`loginView`), the audit row
//   of every approval (`sameAddress`).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { BROWSER_IP, CLI_IP, deviceApp, meta } from '../device-code/setup';

describe('A170: consent phishing with a device code', () => {
  it('approves nothing without the explicit confirmation', async () => {
    const t = deviceApp();
    const victim = await t.user();
    const attacker = await t.start({ deviceName: 'MacBook-Pro' });

    for (const startedOnMyDevice of [undefined, false, 'true', 1, 'yes'])
      expect(
        await t.auth.deviceCode.approve({
          session: victim.session,
          userCode: attacker.userCode,
          startedOnMyDevice,
          meta: meta(),
        } as never),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'confirmation_missing' });

    expect(await t.pollNow(attacker.deviceCode)).toMatchObject({ error: 'authorization_pending' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'device_code.refused',
      userId: victim.userId,
      reason: 'confirmation_missing',
    });
  });

  it('shows the victim where the login started, and records it with the approval', async () => {
    const t = deviceApp();
    const victim = await t.user();
    const attacker = await t.start({ deviceName: 'MacBook-Pro' });

    const shown = await t.auth.deviceCode.lookup({
      session: victim.session,
      userCode: attacker.userCode,
      meta: meta(BROWSER_IP),
    });

    expect(shown).toMatchObject({
      ok: true,
      value: {
        client: { name: 'Acme CLI' },
        deviceName: 'MacBook-Pro',
        startedFrom: { ip: CLI_IP, location: 'Lisbon, Portugal' },
        sameAddress: false,
      },
    });

    // With the confirmation it is the victim's decision, and on the record.
    expect(await t.approve(victim, attacker.userCode)).toMatchObject({
      ok: true,
      value: { login: { sameAddress: false } },
    });

    expect(t.audit.events.find((e) => e.type === 'device_code.approved')).toMatchObject({
      userId: victim.userId,
      data: { sameAddress: false, client: 'acme-cli' },
    });
  });

  it('never puts the user code in a link', async () => {
    const t = deviceApp();
    const started = await t.start();

    expect(Object.keys(started).sort()).toEqual([
      'deviceCode',
      'expiresIn',
      'interval',
      'userCode',
      'verificationUri',
    ]);

    expect(started.verificationUri).not.toContain(started.userCode);
  });
});
