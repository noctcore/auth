import { verifyRequestOrigin } from '@noctcore/auth';

/** What the app decides for one public hostname. None of it comes from a request. */
export interface HostSettings {
  /** The origin that every link in a mail and the allowed `Origin` of this host are built from. */
  readonly origin: string;
}

/** The allowlist: the exact `Host` values this deployment serves, with the settings of each. */
export const hosts: ReadonlyMap<string, HostSettings> = new Map([
  ['app.example', { origin: 'https://app.example' }],
  ['eu.example', { origin: 'https://eu.example' }],
]);

/**
 * The allowlisted key and settings for a `Host` header value, or null for anything else.
 * The value is only looked up, whole, in `hosts`: it is never copied into a URL, a cookie
 * or a mail, and what comes back is the allowlist's own string.
 */
export function allowedHost(
  host: string | undefined,
): { readonly key: string; readonly settings: HostSettings } | null {
  if (host === undefined) return null;

  const key = host.toLowerCase();
  const settings = hosts.get(key);

  return settings === undefined ? null : { key, settings };
}

/** The CSRF origin check for one host: an unsafe request must come from that host's own origin. */
export function originAllowed(
  settings: HostSettings,
  request: { readonly method: string; readonly origin: string | undefined },
): boolean {
  return verifyRequestOrigin({
    method: request.method,
    origin: request.origin,
    allowedOrigins: [settings.origin],
  });
}
