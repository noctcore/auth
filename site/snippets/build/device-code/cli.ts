import { hostname } from 'node:os';

const BASE = process.env.APP_URL ?? 'https://app.example';
const CLIENT_ID = 'acme-cli';

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function post(path: string, body: object) {
  const response = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });

  return { status: response.status, json: (await response.json()) as Record<string, unknown> };
}

/** Signs in through the browser and returns the API key, or the reason there is none. */
export async function deviceLogin(scopes: readonly string[]): Promise<string> {
  const started = await post('/api/device/code', {
    client_id: CLIENT_ID,
    // Shown on the approval screen as the device's own claim: name the machine.
    device_name: hostname().slice(0, 64),
    scope: scopes.join(' '),
  });

  if (started.status !== 200) throw new Error('the server refused to start a login');

  // The device code is this CLI's secret: never print, log or send it anywhere but the token route.
  const deviceCode = String(started.json.device_code);
  let interval = Number(started.json.interval);
  // A monotonic clock: the deadline does not move when the wall clock does.
  const deadline = performance.now() + Number(started.json.expires_in) * 1000;

  console.log(`Open ${String(started.json.verification_uri)}, sign in, and enter ${String(started.json.user_code)}.`);
  console.log('Approve only if you started this on this device just now.');

  while (performance.now() < deadline) {
    await sleep(interval * 1000);

    const polled = await post('/api/device/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      client_id: CLIENT_ID,
      device_code: deviceCode,
    });

    // The key, once. Write it to a file only its user can read, or the OS keychain.
    if (polled.status === 200) return String(polled.json.access_token);

    const error = String(polled.json.error);

    // The server enforces the interval: slow down when it says so, or lose the login.
    if (error === 'slow_down') interval = Number(polled.json.interval ?? interval + 5);
    else if (error !== 'authorization_pending') throw new Error(`sign-in ended: ${error}`);
  }

  throw new Error('sign-in ended: expired_token');
}
