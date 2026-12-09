import type { RequestMeta } from '@noctcore/auth';
import { auth } from './auth';

/**
 * A login challenge passed by a remembered device, when this browser holds
 * the device cookie and the device is still trusted; null otherwise, and the
 * user types a code. A device only skips the challenge, never the password
 * and never a step-up.
 */
export async function passWithRememberedDevice(
  challenge: string,
  cookieHeader: string | null,
  meta: RequestMeta,
) {
  const token = auth.twoFactor.readTrustedDeviceToken(cookieHeader);

  if (token === null) return null;

  const passed = await auth.twoFactor.verifyChallenge({
    challenge,
    proof: { kind: 'trusted-device', token },
    meta,
  });

  return passed.ok ? passed.value : null;
}
