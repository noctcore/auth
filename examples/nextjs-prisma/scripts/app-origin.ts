/** The hosts a bearer key may reach over plain HTTP: this machine only. */
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * The origin the script sends the API key to, from APP_ORIGIN (localhost by
 * default). Refuses `http:` for any host but this machine, so the key never
 * crosses a network in cleartext, and anything that is not http or https.
 */
export function appOrigin(value: string | undefined): string {
  const url = new URL(value ?? 'http://localhost:3100');

  if (url.protocol === 'https:') return url.origin;

  if (url.protocol === 'http:' && LOOPBACK.has(url.hostname)) return url.origin;

  throw new Error(
    'APP_ORIGIN must be https, or http on localhost, 127.0.0.1 or [::1]: the API key would travel in cleartext',
  );
}
