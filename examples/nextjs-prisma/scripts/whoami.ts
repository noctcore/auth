// Calls the kit's API key route the way a script, a CLI or a bot would:
//   API_KEY=nxk_... npm run whoami
// The key goes in the Authorization header only: never in the URL, where a
// log or a proxy would keep it, and over https unless the server is this
// machine (scripts/app-origin.ts).
import process from 'node:process';
import { appOrigin } from './app-origin';

const origin = appOrigin(process.env['APP_ORIGIN']);
const key = process.env['API_KEY'];

if (!key) {
  console.error('Set API_KEY to a key made on the account page (it starts with nxk_).');
  process.exit(2);
}

const response = await fetch(new URL('/api/v1/account', origin), {
  headers: { authorization: `Bearer ${key}` },
  signal: AbortSignal.timeout(10_000),
});

// The answer as JSON on stdout: the status, and the body when the key was accepted.
if (response.ok) {
  const body: unknown = await response.json();

  console.log(JSON.stringify({ status: response.status, body }, null, 2));
} else {
  // A refusal says what by its status: 401 invalid_token, 403 forbidden, 429 rate_limited.
  console.log(JSON.stringify({ status: response.status }, null, 2));
  process.exitCode = 1;
}
