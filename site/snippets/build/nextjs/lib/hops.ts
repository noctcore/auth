/**
 * The number of proxies in front of Next.js that append to X-Forwarded-For,
 * from the environment. Unset, empty or anything but a whole number is NaN,
 * which createNextAuth refuses at startup instead of trusting a guess (an
 * empty `TRUSTED_HOPS=` would otherwise read as 0).
 */
export function readTrustedHops(raw: string | undefined): number {
  const value = raw?.trim() ?? '';

  return /^\d+$/u.test(value) ? Number(value) : Number.NaN;
}
