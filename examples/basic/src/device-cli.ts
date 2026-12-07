/**
 * The CLI side of a device login against this example (RFC 8628 style):
 * start, show the code, poll at the interval the server sets, and keep the
 * API key it hands back. The end-to-end test drives `deviceLogin` itself.
 *
 *   APP_URL=http://localhost:3000 bun src/device-cli.ts
 *
 * The device code is the CLI's secret: it is never printed, logged or sent
 * anywhere but the token route. The user code is what the user types on the
 * verification page, signed in, in their own browser.
 */
import { hostname } from 'node:os';

export interface DeviceLoginOptions {
  /** The app's origin. */
  readonly base: string;
  readonly clientId: string;
  readonly deviceName: string;
  readonly scopes: readonly string[];
  /** Shows the user where to go and what to type. */
  readonly show: (prompt: { readonly userCode: string; readonly verificationUri: string }) => void;
  /** Waits; the test passes a fake that records the waits. */
  readonly sleep?: (ms: number) => Promise<void>;
  readonly fetch?: typeof fetch;
}

/** What a finished login gave: the key and its scopes, or why there is none. */
export type DeviceLoginOutcome =
  | { readonly ok: true; readonly token: string; readonly scopes: readonly string[] }
  | { readonly ok: false; readonly error: string };

const realSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function deviceLogin(options: DeviceLoginOptions): Promise<DeviceLoginOutcome> {
  const send = options.fetch ?? fetch;
  const sleep = options.sleep ?? realSleep;

  const post = async (path: string, body: object) => {
    const response = await send(`${options.base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });

    return { status: response.status, json: (await response.json()) as Record<string, unknown> };
  };

  const started = await post('/api/device/code', {
    client_id: options.clientId,
    device_name: options.deviceName,
    scope: options.scopes.join(' '),
  });

  if (started.status !== 200) return { ok: false, error: 'start_refused' };

  const deviceCode = String(started.json['device_code']);
  let interval = Number(started.json['interval']);
  // A monotonic clock: the deadline does not move with the wall clock.
  const deadline = performance.now() + Number(started.json['expires_in']) * 1000;

  options.show({
    userCode: String(started.json['user_code']),
    verificationUri: String(started.json['verification_uri']),
  });

  while (performance.now() < deadline) {
    await sleep(interval * 1000);

    const polled = await post('/api/device/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      client_id: options.clientId,
      device_code: deviceCode,
    });

    if (polled.status === 200)
      return {
        ok: true,
        token: String(polled.json['access_token']),
        scopes: String(polled.json['scope']).split(' ').filter(Boolean),
      };

    const error = String(polled.json['error']);

    // The server keeps the interval: slow down when it says so, or lose the code.
    if (error === 'slow_down') interval = Number(polled.json['interval'] ?? interval + 5);
    else if (error !== 'authorization_pending') return { ok: false, error };
  }

  return { ok: false, error: 'expired_token' };
}

if (import.meta.main) {
  const outcome = await deviceLogin({
    base: process.env['APP_URL'] ?? 'http://localhost:3000',
    clientId: 'example-cli',
    deviceName: hostname().slice(0, 64),
    scopes: ['repo:read'],
    show: ({ userCode, verificationUri }) =>
      process.stdout.write(
        `Open ${verificationUri}, sign in, and enter ${userCode}.\n` +
          'Approve only if you started this on this device just now.\n',
      ),
  });

  if (!outcome.ok) {
    process.stderr.write(`sign-in failed: ${outcome.error}\n`);
    process.exitCode = 1;
  } else {
    // A real CLI writes it to a file only its user can read, or the OS keychain.
    process.stdout.write(`Signed in with scopes ${outcome.scopes.join(', ')}.\n`);
  }
}
