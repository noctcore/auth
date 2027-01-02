// Shared setup for the account export tests: an app with every plugin that
// keeps data per user (two-factor, OAuth, API keys, membership, invitations)
// on in-memory stores, and an account with every feature enrolled, with the
// list of every secret the stores and the flows hold for it.
import { createHash } from 'node:crypto';

import { decodeBase32IgnorePadding } from '@oslojs/encoding';

import type { AuthConfig, AuthPlugin, AuthUser, StoredSession } from '../../src';
import { generateToken } from '../../src/crypto/random';
import { apiKeys } from '../../src/plugins/api-keys';
import { invitations } from '../../src/plugins/invitations';
import { membership } from '../../src/plugins/membership';
import { oauth, oidc } from '../../src/plugins/oauth';
import { twoFactor } from '../../src/plugins/two-factor';
import { timeStep, totpCode } from '../../src/plugins/two-factor/totp';
import {
  MemoryApiKeyStore,
  MemoryInvitationStore,
  MemoryMembershipStore,
  MemoryProviderAccountStore,
  MemoryTwoFactorStore,
} from '../../src/testing';
import { CLIENT_ID, CLIENT_SECRET, fixtureIdp, ISSUER, REDIRECT_URI } from '../oauth/fixture-idp';
import { testCipher } from '../two-factor/setup';
import { meta, PASSWORD, SECRET, setup } from './setup';

export const EMAIL = 'ada@example.com';
export const SCOPE = 'org_1';
export const KEY_PREFIX = 'acme';

type Session = StoredSession<Record<string, never>>;
type Overrides = Partial<
  Omit<AuthConfig<AuthUser, Record<string, never>, readonly AuthPlugin[]>, 'stores' | 'mailer'>
>;

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

/** An app with every plugin that keeps data per user; `plugins` adds more after them. */
export async function exportApp(overrides: Overrides = {}) {
  let now = () => Date.UTC(2026, 0, 1);
  const idp = await fixtureIdp({ now: () => now() });

  const stores = {
    twoFactor: new MemoryTwoFactorStore(),
    providers: new MemoryProviderAccountStore(),
    keys: new MemoryApiKeyStore(),
    members: new MemoryMembershipStore(),
    invitations: new MemoryInvitationStore(),
  };

  const plugins = {
    twoFactor: twoFactor({ store: stores.twoFactor, cipher: testCipher().cipher, issuer: 'Acme' }),
    oauth: oauth({
      store: stores.providers,
      providers: [
        oidc({
          id: 'acme',
          issuer: ISSUER,
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT_URI,
        }),
      ],
      http: { fetch: idp.fetch },
      returnTo: { allowed: ['/app/'] },
    }),
    apiKeys: apiKeys({
      store: stores.keys,
      prefix: KEY_PREFIX,
      scopes: ['repo:read'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    }),
    membership: membership({ store: stores.members, adminRoles: ['owner'] }),
    invitations: invitations({
      store: stores.invitations,
      authorize: () => true,
      onAccept: () => {},
      url: (token) => `https://app.example/invite#${token}`,
    }),
  };

  const env = setup({
    ...overrides,
    plugins: [...Object.values(plugins), ...((overrides.plugins ?? []) as AuthPlugin[])],
  });

  now = () => env.clock.now();

  const auth = env.auth as typeof env.auth & {
    twoFactor: ReturnType<NonNullable<typeof plugins.twoFactor.flows>>;
    apiKeys: ReturnType<NonNullable<typeof plugins.apiKeys.flows>>;
  };

  const codeFor = (secret: string) =>
    totpCode(decodeBase32IgnorePadding(secret), timeStep(env.clock.now()));

  /**
   * An account with every feature enrolled: a password, a confirmed TOTP
   * factor with its recovery codes, a trusted device, a linked provider
   * account with both tokens kept, an API key, a membership, an invitation
   * sent and one received, a temporary lock and, with `pendingAction`, an
   * action it owes. `secrets` lists every secret the stores and the flows
   * hold for it.
   */
  async function enrolledEverywhere(options: { readonly pendingAction?: boolean } = {}) {
    const { session: first, token: firstToken } = await env.signedInUser(EMAIL);
    const userId = first.userId;

    await env.stores.users.markEmailVerified(userId, EMAIL as never);

    const started = await auth.twoFactor.enroll({ session: first as Session, meta: meta() });

    if (!started.ok) throw new Error(`enroll failed: ${started.reason}`);

    const totpSecret = started.value.secret;

    const confirmed = await auth.twoFactor.confirmEnrollment({
      session: first as Session,
      code: codeFor(totpSecret),
      meta: meta(),
    });

    if (!confirmed.ok) throw new Error(`confirm failed: ${confirmed.reason}`);

    env.clock.advance(30_000);

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

    const passed = await auth.twoFactor.verifyChallenge({
      challenge: login.value.challenge,
      proof: { kind: 'totp', code: codeFor(totpSecret) },
      rememberDevice: true,
      meta: meta('198.51.100.4'),
    });

    if (!passed.ok) throw new Error(`challenge failed: ${passed.reason}`);

    env.clock.advance(30_000);

    const session = passed.value.session.session as Session;

    const key = await auth.apiKeys.create({
      session,
      name: 'CI deploy',
      scopes: ['repo:read'],
      expiresIn: '30d',
      secondFactor: codeFor(totpSecret),
      meta: meta(),
    });

    if (!key.ok) throw new Error(`key failed: ${key.reason}`);

    const linkedAt = env.clock.now();

    await stores.providers.link({
      provider: 'acme',
      subject: 'idp-subject-1',
      userId,
      issuer: ISSUER,
      createdAt: linkedAt,
      accessToken: `sealed-access:${generateToken()}`,
      refreshToken: `sealed-refresh:${generateToken()}`,
      accessTokenExpiresAt: linkedAt + 3_600_000,
    });

    await stores.members.addMember({ scope: SCOPE, userId, role: 'owner' });

    const sentToken = generateToken();
    const receivedToken = generateToken();
    const inviteAt = env.clock.now();

    await stores.invitations.create(
      {
        id: 'inv-sent',
        hash: sha256(sentToken),
        scope: SCOPE,
        email: 'grace@example.com',
        inviterId: userId,
        payload: { role: 'member', note: generateToken() },
        createdAt: inviteAt,
        expiresAt: inviteAt + 86_400_000,
      },
      inviteAt,
    );

    await stores.invitations.create(
      {
        id: 'inv-received',
        hash: sha256(receivedToken),
        scope: 'org_2',
        email: EMAIL,
        inviterId: 'someone-else',
        payload: { role: 'member' },
        createdAt: inviteAt,
        expiresAt: inviteAt + 86_400_000,
      },
      inviteAt,
    );

    // A temporary lock, from wrong proofs at the password.
    for (let attempt = 0; attempt < 11; attempt++)
      await env.auth.context.recordFailedProof({ userId, meta: meta() });

    if (options.pendingAction === true)
      await env.auth.accounts.requireAction({ userId, action: 'accept-terms' });

    const secrets = await secretsOf(userId, [
      firstToken,
      passed.value.session.token,
      totpSecret,
      ...confirmed.value.recoveryCodes,
      ...(passed.value.trustedDevice ? [passed.value.trustedDevice.token] : []),
      key.value.token,
      sentToken,
      receivedToken,
      SECRET,
    ]);

    return { userId, session, token: passed.value.session.token, totpSecret, secrets };
  }

  /** Every secret the stores hold for the user, with the ones the flows handed out. */
  async function secretsOf(userId: string, handedOut: readonly string[]): Promise<string[]> {
    const credential = await env.stores.users.findCredentialById(userId);
    const sessions = await env.stores.sessions.listByUser(userId);
    const factor = await stores.twoFactor.findFactor(userId);
    const devices = await stores.twoFactor.listTrustedDevices(userId);
    const links = await stores.providers.listByUser(userId);
    const keys = await stores.keys.listByUser(userId);
    const sent = await stores.invitations.listByInviter(userId);
    const received = await stores.invitations.listByEmail(EMAIL);

    const codes = (stores.twoFactor as unknown as { recoveryCodes: Map<string, Set<string>> })
      .recoveryCodes;

    const tokens = (
      env.stores.tokens as unknown as { tokens: Map<string, { userId: string; hash: string }> }
    ).tokens;

    const held = [
      credential?.passwordHash,
      ...sessions.map((s) => s.id),
      factor?.secret,
      ...(codes.get(userId) ?? []),
      ...devices.map((d) => d.hash),
      ...links.flatMap((l) => [l.accessToken, l.refreshToken]),
      ...keys.map((k) => k.hash),
      ...[...sent, ...received].map((i) => i.hash),
      ...[...tokens.values()].filter((t) => t.userId === userId).map((t) => t.hash),
    ];

    const all = [...handedOut, ...held].filter(
      (value): value is string => typeof value === 'string' && value.length > 0,
    );

    if (all.length < 15) throw new Error(`expected every secret, found ${all.length}`);

    return all;
  }

  return {
    ...env,
    auth,
    plugins,
    stores: { ...env.stores, ...stores },
    codeFor,
    enrolledEverywhere,
  };
}

export type ExportApp = Awaited<ReturnType<typeof exportApp>>;
