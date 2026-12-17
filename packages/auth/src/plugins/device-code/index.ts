/**
 * @noctcore/auth/device-code: signing a CLI (or a TV, or any device without a
 * good keyboard) in through the user's browser, in the style of RFC 8628,
 * without a password typed into a terminal.
 *
 * The CLI starts a login and shows the user code; the user types it on your
 * verification page while signed in, sees which client and device ask, from
 * where, for which scopes, and approves with fresh authentication, the
 * second factor and an explicit "I started this on my device"; the CLI polls
 * with its device code and receives the credential once: a session, or an
 * API key minted from a grant (`@noctcore/auth/api-keys`). The approving
 * browser never receives it.
 *
 * Plugins add flows, never routes: the start and the poll are your two
 * unauthenticated JSON routes for the CLI, lookup, approve and deny your
 * signed-in routes behind CSRF protection.
 *
 * ```ts
 * const keys = apiKeys({ ...keyOptions });
 * const auth = createAuth({
 *   ...config,
 *   plugins: [
 *     keys,
 *     deviceCode({
 *       store: tokens,
 *       verificationUri: 'https://app.example/device',
 *       clients: { 'acme-cli': { name: 'Acme CLI' } },
 *       scopes: ['repo:read'],
 *       credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
 *     }),
 *   ],
 * });
 * const started = await auth.deviceCode.start({ clientId, deviceName, scopes, meta });
 * const decided = await auth.deviceCode.approve({ session, userCode, startedOnMyDevice: true, meta });
 * const polled = await auth.deviceCode.poll({ clientId, deviceCode, meta });
 * ```
 *
 * Guide: Learn, "Device codes"; Build, "Device-code login".
 */
import {
  approveDeviceLogin,
  denyDeviceLogin,
  lookupDeviceLogin,
  type ApproveDeviceLoginInput,
  type DeviceCodeInput,
} from './approve';
import { resolveSettings, type DeviceCodeOptions } from './options';
import { pollDeviceLogin, type PollDeviceLoginInput } from './poll';
import type { Context, KeyCredential, Runtime } from './runtime';
import { startDeviceLogin, type StartDeviceLoginInput } from './start';
import { DeviceLogins } from '../../ports/device-logins';
import { definePlugin } from '../../core/plugins';
import { AuthConfigError } from '../../shared/errors';
import { grantFlowsOf } from '../api-keys/grants';

export { APPROVE_ACTION } from './approve';
export type { ApproveDeviceLoginInput, DeviceCodeInput, DeviceDecision } from './approve';
export { formatUserCode, normalizeUserCode, USER_CODE_ALPHABET, USER_CODE_LENGTH } from './codes';
export { MAX_SLOW_DOWNS, SLOW_DOWN_STEP_MS } from './options';
export type { AttemptRule, DeviceClient, DeviceCodeOptions, DeviceCredential } from './options';
export type {
  DeviceLoginCredential,
  DevicePollError,
  DevicePollResult,
  PollDeviceLoginInput,
} from './poll';
export type { DeviceLoginView } from './runtime';
export type { DeviceAuthorization, StartDeviceLoginInput } from './start';

/**
 * The device-code plugin. `A` is the app's session attribute type, so the
 * sessions the flows take are typed like the core's.
 */
export function deviceCode<A = Record<string, never>>(options: DeviceCodeOptions) {
  const settings = resolveSettings(options);
  let started = false;

  return definePlugin({
    id: 'deviceCode',
    stores: { store: options.store },
    flows: (context) => {
      if (started) throw new AuthConfigError('deviceCode: one plugin instance per createAuth');

      started = true;

      const core = context as Context;

      if (typeof settings.store.incrementAttemptsByHash !== 'function')
        throw new AuthConfigError(
          'deviceCode: the token store needs incrementAttemptsByHash, which counts slow_down answers',
        );

      const { credential } = settings;
      let keys: KeyCredential | null = null;

      if (credential.kind === 'api-key') {
        const grants = grantFlowsOf(credential.apiKeys);

        if (grants?.context !== core)
          throw new AuthConfigError(
            'deviceCode: list the apiKeys plugin given as credential.apiKeys before deviceCode, in the same createAuth',
          );

        keys = { grants, expiresIn: credential.expiresIn };
      }

      // Without a hook, approval asks for fresh authentication only; an app
      // with a second factor of its own must implement this hook.
      if (
        core.hooks.beforePasswordChange.length > 0 &&
        core.hooks.beforeSensitiveAction.length === 0
      )
        core.logger.warn(
          'deviceCode: beforePasswordChange hooks are set but no beforeSensitiveAction hook, so approving a device asks for no second factor',
          {},
        );

      const r: Runtime = {
        core,
        settings,
        logins: new DeviceLogins(settings.store, core.clock),
        keys,
      };

      return {
        /**
         * Starts a login for a CLI: the device code to poll with, the user
         * code to show, where to type it, the expiry and the poll interval.
         * Unauthenticated: throttled per address.
         */
        start: (input: StartDeviceLoginInput) => startDeviceLogin(r, input),
        /** What a typed user code asks for, for the approval screen. Decides nothing. */
        lookup: (input: DeviceCodeInput<A>) => lookupDeviceLogin(r, input),
        /**
         * Approves the login once. Needs a live, fresh session, the second
         * factor and `startedOnMyDevice: true`; answers a confirmation, never
         * the credential.
         */
        approve: (input: ApproveDeviceLoginInput<A>) => approveDeviceLogin(r, input),
        /** Denies the login once: the CLI's next poll answers `access_denied`. */
        deny: (input: DeviceCodeInput<A>) => denyDeviceLogin(r, input),
        /** The CLI's poll: an RFC 8628 error, or the credential, once. */
        poll: (input: PollDeviceLoginInput) => pollDeviceLogin(r, input),
      };
    },
  });
}
