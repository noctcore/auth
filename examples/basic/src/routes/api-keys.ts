// An API key as the credential of a CLI. Keys are made only through a device
// login here (routes/device-code.ts), so this file holds the one route that
// reads one: `Authorization: Bearer <key>` names the key's owner and scopes.
import { failure, send } from '../http';
import type { App, Route } from '../types';

export function apiKeyRoutes({ auth }: App): Route[] {
  return [
    {
      method: 'GET',
      path: '/api/keys/whoami',
      handler: async ({ req, res, url, meta }) => {
        const key = await auth.apiKeys.verify({
          headers: req.headersDistinct,
          url: url.href,
          meta,
        });

        if (!key.ok) return failure(res, key);

        return send(res, 200, { email: key.value.user.email, scopes: key.value.scopes });
      },
    },
  ];
}
