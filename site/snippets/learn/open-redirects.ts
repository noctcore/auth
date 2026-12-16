import { returnToCheck } from '@noctcore/auth';

// The origin comes from config, never from the Host or X-Forwarded-Host header.
const APP_ORIGIN = process.env.APP_ORIGIN ?? 'https://app.example';

// Checked once at startup: a bad origin or fallback throws an AuthConfigError here.
const returnTo = returnToCheck({
  origin: APP_ORIGIN,
  // Other origins an absolute URL may name, exactly. Default none.
  allow: ['https://docs.app.example'],
  // Where a refused or missing value goes. Required.
  fallback: '/account',
});

/** After sign-in: where to send the browser, from `?returnTo=`. */
export function afterSignIn(url: URL): string {
  return returnTo(url.searchParams.get('returnTo'));
}

afterSignIn(new URL('https://app.example/sign-in?returnTo=%2Fsettings%3Ftab%3Dkeys'));
// '/settings?tab=keys'
afterSignIn(new URL('https://app.example/sign-in?returnTo=%2F%2Fevil.example'));
// '/account'
