/**
 * The code an authenticator app shows, for a test that types one: after
 * `testUser({ twoFactor: true })`, or on the page that confirms an
 * enrollment `testSession({ secondFactor: 'pending' })` started.
 *
 * Guide: Build, "Testing your app".
 */
import { decodeBase32IgnorePadding } from '@oslojs/encoding';
import { assertHelperRuns } from '../shared/test-helpers';
import { timeStep, totpCode } from '../plugins/two-factor/totp';
import { systemClock } from '../ports/clock';

/**
 * The 6-digit TOTP code for the base32 `secret` at `at` (ms since the epoch,
 * default now; pass the app's clock when it is not the system clock). A code
 * spends its 30-second step: after a sign-in or a step-up with one, the next
 * one the plugin accepts is from a later step.
 */
export function authenticatorCode(secret: string, at: number = systemClock.now()): string {
  assertHelperRuns('authenticatorCode');

  return totpCode(
    decodeBase32IgnorePadding(secret.replace(/\s/gu, '').toUpperCase()),
    timeStep(at),
  );
}
