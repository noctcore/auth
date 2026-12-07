// A408: a device login's credential reaching the approving browser.
//
// The browser that approves is not the device that logs in. If the approval
// answer carried the key or the session token (or the grant that mints it),
// a script on the page, a browser extension, a proxy log or the attacker in
// a consent phishing attempt who asks the victim to paste "the result"
// would hold the CLI's credential; so would anyone reading audit rows or
// logs.
//
// Stopped by: plugins/device-code/approve.ts (the approval answers only the
//   login view; the grant stays in the decision row), plugins/device-code/poll.ts
//   (the credential is minted when the CLI polls with its device code and
//   handed to that poll only), plugins/device-code/runtime.ts (the view
//   holds no secret; refusals and audit rows carry ids only).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { deviceApp, meta } from '../device-code/setup';

describe('A408: credential visible in the approving browser', () => {
  for (const credential of ['api-key', 'session'] as const)
    it(`keeps the ${credential} out of every browser answer, audit row and log line`, async () => {
      const t = deviceApp({ credential });
      const owner = await t.user();
      const { deviceCode, userCode } = await t.start();

      const browser = [
        await t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() }),
        await t.approve(owner, userCode),
      ];

      const polled = await t.poll(deviceCode);

      if (!polled.ok) throw new Error(`poll failed: ${polled.reason}`);

      const secret = polled.value.token;
      const seen = JSON.stringify({ browser, audit: t.audit.events, logs: t.lines });

      expect(seen).not.toContain(secret);
      expect(seen).not.toContain(deviceCode);
      expect(seen).not.toMatch(/[0-9a-f]{24}\.[0-9a-f]{64}/u);
      expect(JSON.stringify(browser)).not.toMatch(/token|grant|secret/iu);
    });
});
