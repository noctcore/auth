// Signing a CLI in through the browser (`@noctcore/auth/device-code`), with an
// API key as the credential. `src/device-cli.ts` is the CLI side.
//   POST /api/device/code     { client_id, device_name, scope? }       the CLI starts
//   POST /api/device/token    { client_id, device_code }               the CLI polls
//   POST /api/device/lookup   { user_code }                            signed in: what asks
//   POST /api/device/approve  { user_code, started_on_my_device, second_factor? }   signed in, fresh
//   POST /api/device/deny     { user_code }                            signed in
//
// The two CLI routes read no cookie, so they skip the CSRF check; the browser
// routes keep it.
import { failure, noSession, send, str } from '../http';
import type { App, Route } from '../types';

export function deviceCodeRoutes({ auth }: App): Route[] {
  return [
    {
      method: 'POST',
      path: '/api/device/code',
      csrf: false,
      handler: async ({ res, body, meta }) => {
        const result = await auth.deviceCode.start({
          clientId: str(body['client_id']),
          deviceName: str(body['device_name']),
          scopes: str(body['scope']).split(' ').filter(Boolean),
          meta,
        });

        if (!result.ok) return failure(res, result);

        // RFC 8628 names; no verification_uri_complete, so the code is never in a link.
        return send(res, 200, {
          device_code: result.value.deviceCode,
          user_code: result.value.userCode,
          verification_uri: result.value.verificationUri,
          expires_in: result.value.expiresIn,
          interval: result.value.interval,
        });
      },
    },

    {
      method: 'POST',
      path: '/api/device/token',
      csrf: false,
      handler: async ({ res, body, meta }) => {
        const result = await auth.deviceCode.poll({
          clientId: str(body['client_id']),
          deviceCode: str(body['device_code']),
          meta,
        });

        if (!result.ok)
          return send(res, 400, {
            error: result.error,
            ...(result.interval === undefined ? {} : { interval: result.interval }),
          });

        const credential = result.value;

        if (credential.kind !== 'api-key') return send(res, 500, { error: 'server_error' });

        return send(res, 200, {
          access_token: credential.token,
          token_type: 'Bearer',
          scope: credential.key.scopes.join(' '),
        });
      },
    },

    {
      method: 'POST',
      path: '/api/device/lookup',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.deviceCode.lookup({
          session,
          userCode: str(body['user_code']),
          meta,
        });

        return result.ok ? send(res, 200, { login: result.value }) : failure(res, result);
      },
    },

    {
      method: 'POST',
      path: '/api/device/deny',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.deviceCode.deny({
          session,
          userCode: str(body['user_code']),
          meta,
        });

        return result.ok ? send(res, 200, { denied: true }) : failure(res, result);
      },
    },

    // The approval answers a confirmation only; the key goes to the CLI's next poll.
    {
      method: 'POST',
      path: '/api/device/approve',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        // The page asks "I started this on my own device" as its own unchecked box.
        if (body['started_on_my_device'] !== true)
          return send(res, 400, { error: { code: 'confirmation_required' } });

        // Step-up. An account with a second factor must prove it to mint a key.
        // Without a code, or a step-up the session already holds (routes/two-factor.ts,
        // `POST /api/2fa/step-up`), the flow answers `second_factor_required` and the
        // page asks for a code, then retries with `second_factor` or after the step-up.
        const secondFactor = str(body['second_factor']);

        const result = await auth.deviceCode.approve({
          session,
          userCode: str(body['user_code']),
          startedOnMyDevice: true,
          ...(secondFactor ? { secondFactor } : {}),
          meta,
        });

        return result.ok ? send(res, 200, { approved: true }) : failure(res, result);
      },
    },
  ];
}
