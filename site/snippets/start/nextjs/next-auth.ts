import 'server-only';
import { createNextAuth } from '@noctcore/auth-nextjs';
import { auth } from './auth';

const csrfSecret = process.env.CSRF_SECRET;

if (!csrfSecret) throw new Error('Set CSRF_SECRET to 32 random bytes or more');

// Checked once, here: a short CSRF secret, an empty origin list or a hop
// count that is not a whole number from 0 to 16 stops the app at startup.
export const nextAuth = createNextAuth({
  auth,
  // The number of proxies in front of Next.js that append to X-Forwarded-For.
  trustedHops: 0,
  csrf: {
    // Not the auth secret: a different value of 32 bytes or more.
    secrets: [csrfSecret],
    allowedOrigins: [process.env.APP_ORIGIN ?? 'http://localhost:3000'],
  },
});
