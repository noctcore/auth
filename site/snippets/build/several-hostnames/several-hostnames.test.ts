import assert from 'node:assert/strict';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { memoryStores, plainHasher, recordingMailer } from '@noctcore/auth/testing';
import { hostAuthFactory } from './auth-for-host.ts';
import { handle } from './handle.ts';
import { allowedHost, hosts, originAllowed } from './hosts.ts';

const password = 'correct horse battery staple';
const meta = { ip: '203.0.113.7' };

/** Two hosts, each with stores of its own, or the same stores when `shared` is set. */
function setup(options: { shared?: boolean } = {}) {
  const hasher = plainHasher();
  const mailer = recordingMailer();
  const made = new Map<string, ReturnType<typeof memoryStores>>();
  const common = memoryStores();

  const hostAuth = hostAuthFactory({
    hasher,
    mailer,
    stores: (key) => {
      if (options.shared) return common;

      const stores = memoryStores();

      made.set(key, stores);

      return stores;
    },
    secret: (key) => `secret-of-${key}-which-is-at-least-32-bytes`,
  });

  const factory = {
    forHost: (host: string | undefined) => hostAuth.resolve(host)?.auth ?? null,
    get size() {
      return hostAuth.size;
    },
  };

  /** An account on a host, written straight to that host's user store. */
  async function addUser(key: string, email: string) {
    // The instance first: a host's stores are made with it.
    const auth = factory.forHost(key);

    assert.ok(auth);

    const stores = options.shared ? common : made.get(key);

    assert.ok(stores, `no stores for ${key}`);

    const normalized = auth.normalizeEmail(email);

    assert.ok(normalized);

    const user = await stores.users.create({
      email: normalized,
      passwordHash: await hasher.hash(password),
    });

    assert.ok(user);

    return user;
  }

  return { factory, hostAuth, mailer, addUser };
}

test('one instance per allowlisted host, made once, and none for any other host', () => {
  const { factory } = setup();

  const first = factory.forHost('app.example');
  const second = factory.forHost('eu.example');

  assert.ok(first);
  assert.ok(second);
  assert.notEqual(first, second);
  assert.equal(factory.forHost('APP.example'), first);
  assert.equal(factory.size, 2);

  for (const forged of [
    'evil.example',
    'app.example.evil.example',
    'app.example:8443',
    'app.example.',
    'app.example@evil.example',
    'evil.example/app.example',
    '',
    undefined,
  ]) {
    assert.equal(factory.forHost(forged), null, String(forged));
  }

  // Nothing a request sent grew the cache.
  assert.equal(factory.size, 2);
});

test('a forged Host header changes no link: mail links come from the allowlisted origin', async () => {
  const { factory, mailer, addUser } = setup();

  await addUser('app.example', 'ada@example.com');

  // Not on the list: no instance, so no reset and no mail.
  assert.equal(factory.forHost('evil.example'), null);
  assert.equal(mailer.sent.length, 0);

  // On the list: the request's other headers never reach the link.
  const forged = {
    host: 'app.example',
    'x-forwarded-host': 'evil.example',
    forwarded: 'host=evil.example',
    origin: 'https://evil.example',
  };

  const auth = factory.forHost(forged.host);

  assert.ok(auth);

  await auth.requestPasswordReset({ email: 'ada@example.com', meta });
  await auth.flush();

  const url = mailer.last('password-reset')?.url ?? '';

  assert.ok(url.startsWith('https://app.example/reset-password#'), url);
  assert.ok(!url.includes('evil.example'), url);

  // The other host builds its links on its own origin.
  const eu = factory.forHost('eu.example');

  assert.ok(eu);

  await addUser('eu.example', 'grace@example.com');
  await eu.requestPasswordReset({ email: 'grace@example.com', meta });
  await eu.flush();

  assert.ok((mailer.last('password-reset')?.url ?? '').startsWith('https://eu.example/reset-password#'));
});

test('the session cookie is host-only, and a session is not valid on the other host', async () => {
  const { factory, addUser } = setup();

  await addUser('app.example', 'ada@example.com');

  const app = factory.forHost('app.example');
  const eu = factory.forHost('eu.example');

  assert.ok(app);
  assert.ok(eu);

  const login = await app.login({ email: 'ada@example.com', password, meta });

  assert.ok(login.ok && login.value.kind === 'session');

  const { cookie } = login.value.session;

  // `__Host-` means no Domain and Path=/: the browser keeps it for this host alone.
  assert.equal(cookie.name, '__Host-session');
  assert.equal(cookie.attributes.secure, true);
  assert.equal(cookie.attributes.path, '/');
  assert.ok(!('domain' in cookie.attributes));

  assert.equal((await app.validateRequest({ token: cookie.value, meta })).ok, true);

  // The same token, handed to the other host's instance: its stores hold no such session.
  assert.equal((await eu.validateRequest({ token: cookie.value, meta })).ok, false);
});

test('with one shared store the cookie scope is the only wall, so give each host its own', async () => {
  const { factory, addUser } = setup({ shared: true });

  await addUser('app.example', 'ada@example.com');

  const app = factory.forHost('app.example');
  const eu = factory.forHost('eu.example');

  assert.ok(app);
  assert.ok(eu);

  const login = await app.login({ email: 'ada@example.com', password, meta });

  assert.ok(login.ok && login.value.kind === 'session');

  const token = login.value.session.cookie.value;

  // A token that reaches the other instance is valid there: only a browser's host-only
  // cookie keeps it from going. Separate stores (or a key prefix) remove that dependence.
  assert.equal((await eu.validateRequest({ token, meta })).ok, true);
});

test('an unsafe request must come from the origin of its own host', () => {
  const app = allowedHost('app.example');
  const eu = allowedHost('eu.example');

  assert.ok(app);
  assert.ok(eu);

  const post = (origin: string | undefined) => ({ method: 'POST', origin });

  assert.equal(originAllowed(app.settings, post('https://app.example')), true);
  assert.equal(originAllowed(app.settings, post(eu.settings.origin)), false);
  assert.equal(originAllowed(app.settings, post('https://evil.example')), false);
  assert.equal(originAllowed(app.settings, post(undefined)), false);
  assert.equal(originAllowed(app.settings, { method: 'GET', origin: undefined }), true);
});

test('every allowlisted host has an https origin of its own', () => {
  const origins = [...hosts.values()].map((settings) => settings.origin);

  assert.equal(new Set(origins).size, origins.length);

  for (const origin of origins) assert.ok(origin.startsWith('https://'), origin);
});

/** One request to a server on this machine, with headers a browser would not let a page set. */
function send(
  server: Server,
  options: { method: string; path: string; headers: Record<string, string>; body?: string },
): Promise<{ status: number; body: string }> {
  const { port } = server.address() as AddressInfo;

  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port, method: options.method, path: options.path, headers: options.headers },
      (res) => {
        const chunks: Buffer[] = [];

        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }),
        );
      },
    );

    req.on('error', reject);
    req.end(options.body);
  });
}

test('over HTTP, a forged Host is refused and forged forwarding headers change no link', async () => {
  const { hostAuth, mailer, addUser } = setup();
  const server = createServer((req, res) => void handle(req, res, (host) => hostAuth.resolve(host)));

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));

  try {
    await addUser('app.example', 'ada@example.com');

    const reset = (headers: Record<string, string>) =>
      send(server, {
        method: 'POST',
        path: '/api/password-reset/request',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify({ email: 'ada@example.com' }),
      });

    // A Host that is not on the list: 421, and nothing was sent.
    const forgedHost = await reset({ host: 'evil.example', origin: 'https://evil.example' });

    assert.equal(forgedHost.status, 421);
    assert.equal(mailer.sent.length, 0);

    // A listed Host with a forged forwarding header: the link is still on the listed origin.
    const forwarded = await reset({
      host: 'app.example',
      origin: 'https://app.example',
      'x-forwarded-host': 'evil.example',
      forwarded: 'host=evil.example',
    });

    assert.equal(forwarded.status, 202);

    await hostAuth.resolve('app.example')?.auth.flush();

    const url = mailer.last('password-reset')?.url ?? '';

    assert.ok(url.startsWith('https://app.example/reset-password#'), url);
    assert.ok(!url.includes('evil.example'), url);

    // A write from another host's origin is refused before any flow runs.
    const crossHost = await reset({ host: 'app.example', origin: 'https://eu.example' });

    assert.equal(crossHost.status, 403);
    assert.equal(mailer.sent.length, 1);
  } finally {
    server.close();
  }
});
