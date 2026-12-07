import 'server-only';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { buildAuth } from '../../node-server/auth';
import { config } from '../../node-server/config';
import { readTrustedHops } from './hops';

export const auth = buildAuth({
  async send(event) {
    process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
  },
});

// Checked once, here: a short CSRF secret, an empty origin list or a hop
// count that is not a whole number from 0 to 16 stops the app at startup.
export const nextAuth = createNextAuth({
  auth,
  // How many proxies in front of Next.js append to X-Forwarded-For. Unset or
  // empty is NaN, which stops the app at startup instead of trusting a guess.
  trustedHops: readTrustedHops(process.env.TRUSTED_HOPS),
  csrf: {
    // Not the auth secret. Add the previous one after it during a rollover.
    secrets: [config.csrfSecret],
    allowedOrigins: [config.origin],
  },
});
