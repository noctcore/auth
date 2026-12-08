// Sign-up. The answer is the same whether or not the address already has an
// account (an existing holder gets an "account exists" mail instead), so the
// form cannot be used to find out who has one.
import { failure, send, str } from '../http';
import type { App, Route } from '../types';

export function signUpRoutes({ auth }: App): Route[] {
  return [
    {
      method: 'POST',
      path: '/api/register',
      handler: async ({ res, body, meta }) => {
        const result = await auth.register({
          email: str(body['email']),
          password: str(body['password']),
          meta,
        });

        if (!result.ok) return failure(res, result);

        return send(res, 202, { status: 'check-your-email' });
      },
    },
  ];
}
