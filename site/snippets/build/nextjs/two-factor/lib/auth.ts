import 'server-only';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { config } from '../../../node-server/config';
import { buildAuth } from '../../../two-factor/auth';
import { readTrustedHops } from '../../lib/hops';

// lib/auth.ts with the two-factor plugin on: the auth from the Two-factor guide.
export const auth = buildAuth({
  async send(event) {
    process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
  },
});

export const nextAuth = createNextAuth({
  auth,
  trustedHops: readTrustedHops(process.env.TRUSTED_HOPS),
  csrf: { secrets: [config.csrfSecret], allowedOrigins: [config.origin] },
});
