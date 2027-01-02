// Shared setup for the purpose matrix (A180, A182, A183): one app with every
// plugin that reads a credential (two-factor, OAuth, API keys, device codes,
// invitations), link mode for every mailed proof, a second app over the same
// stores in code mode (its reset door reads tickets), and every door that
// reads a credential, as a function that presents a value and answers what
// the door said.
import { decodeBase32IgnorePadding } from '@oslojs/encoding';
import type { RequestMeta, StoredSession } from '../../src';
import { createAuth } from '../../src';
import type { AuthCore } from '../../src/core/auth-core';
import { createCsrfToken, verifyCsrfToken } from '../../src/http/csrf';
import { apiKeys } from '../../src/plugins/api-keys';
import { deviceCode } from '../../src/plugins/device-code';
import { invitations } from '../../src/plugins/invitations';
import { oauth, oidc } from '../../src/plugins/oauth';
import { twoFactor } from '../../src/plugins/two-factor';
import { timeStep, totpCode } from '../../src/plugins/two-factor/totp';
import type { AuthUser } from '../../src/ports/stores';
import {
  manualClock,
  MemoryApiKeyStore,
  MemoryInvitationStore,
  MemoryProviderAccountStore,
  MemoryTokenStore,
  MemoryTwoFactorStore,
  memoryStores,
  plainHasher,
  recordingAudit,
  recordingMailer,
} from '../../src/testing';
import { recordingLogger } from '../api-keys/setup';
import { PASSWORD, settled } from '../flows/setup';
import { CLIENT_ID, CLIENT_SECRET, fixtureIdp, ISSUER, REDIRECT_URI } from '../oauth/fixture-idp';
import { testCipher } from '../two-factor/setup';

export const SECRET = 'purpose-matrix-secret-that-is-32-bytes-long';
export const NEW_PASSWORD = 'another long passphrase';
const CLIENT = 'acme-cli';
const BINDING = 'session:purpose-matrix';

type Session = StoredSession<Record<string, never>>;

let ips = 0;

/** A request from an address no other request in the run used, so no per-IP budget fills. */
export function freshMeta(): RequestMeta {
  ips++;

  return {
    ip: `10.${(ips >> 16) & 255}.${(ips >> 8) & 255}.${ips & 255}`,
    userAgent: 'vitest',
    origin: 'https://app.example',
  };
}

const urls = {
  resetPassword: (token: string) => `https://app.example/reset#${token}`,
  verifyEmail: (token: string) => `https://app.example/verify#${token}`,
  confirmEmailChange: (token: string) => `https://app.example/email/confirm#${token}`,
  revertEmailChange: (token: string) => `https://app.example/email/revert#${token}`,
  cancelAccountDeletion: (token: string) => `https://app.example/account/keep#${token}`,
};

/** The one app with every plugin, its code-mode twin and three signed-in users. */
export async function purposeWorld() {
  let now = () => Date.UTC(2026, 0, 1);
  const idp = await fixtureIdp({ now: () => now() });
  const clock = manualClock(Date.UTC(2026, 0, 1));
  const stores = memoryStores(clock);
  const mailer = recordingMailer();
  const audit = recordingAudit();
  const { logger, lines } = recordingLogger();

  now = () => clock.now();

  const keys = apiKeys({
    store: new MemoryApiKeyStore(),
    prefix: 'acme',
    scopes: ['repo:read'],
    permits: () => true,
    isActive: 'no-disabled-accounts',
  });

  const device = deviceCode({
    store: new MemoryTokenStore(),
    verificationUri: 'https://app.example/device',
    clients: { [CLIENT]: { name: 'Acme CLI' } },
    scopes: ['repo:read'],
    credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
  });

  const invites = invitations({
    store: new MemoryInvitationStore(),
    authorize: () => true,
    onAccept: () => undefined,
    url: (token) => `https://app.example/invite#${token}`,
  });

  const tf = twoFactor({
    store: new MemoryTwoFactorStore(),
    cipher: testCipher().cipher,
    issuer: 'Acme',
  });

  const signIn = oauth({
    store: new MemoryProviderAccountStore(),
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
  });

  const shared = {
    allowTestHelpers: true,
    stores,
    password: { hasher: plainHasher(), breachCheck: false as const },
    secret: SECRET,
    urls,
    mailer,
    audit,
    logger,
    clock,
  };

  const app = createAuth({
    ...shared,
    emailVerification: { kind: 'link' },
    passwordReset: { kind: 'link' },
    emailChange: { kind: 'link' },
    accounts: { deletion: { gracePeriod: '7d', schedule: async () => undefined } },
    plugins: [keys, device, invites, tf, signIn],
  });

  /** The same stores in code mode: its reset door reads the ticket a code is exchanged for. */
  const codeApp = createAuth({ ...shared, passwordReset: { kind: 'code' } });

  const auth = app as typeof app & {
    twoFactor: ReturnType<NonNullable<typeof tf.flows>>;
    oauth: ReturnType<NonNullable<typeof signIn.flows>>;
    apiKeys: ReturnType<NonNullable<typeof keys.flows>>;
    deviceCode: ReturnType<NonNullable<typeof device.flows>>;
    invitations: ReturnType<NonNullable<typeof invites.flows>>;
  };

  /** Registers and signs in `email`; its address is marked verified unless `verified` is false. */
  async function user(email: string, verified = true) {
    const registered = await auth.register({ email, password: PASSWORD, meta: freshMeta() });

    if (!registered.ok) throw new Error(`register failed: ${registered.reason}`);

    await settled();

    const login = await auth.login({ email, password: PASSWORD, meta: freshMeta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const issued = login.value.session;

    if (verified) await stores.users.markEmailVerified(issued.session.userId, email as never);

    return {
      email,
      token: issued.token,
      deviceCookie: issued.deviceCookie.value,
      session: issued.session as Session,
      userId: issued.session.userId,
    };
  }

  const victim = await user('ada@example.com');
  const attacker = await user('mallory@example.com');

  return {
    app: auth,
    codeApp,
    core: auth.context as unknown as AuthCore<AuthUser, Record<string, never>>,
    clock,
    stores,
    mailer,
    audit,
    lines,
    idp,
    user,
    victim,
    attacker,
  };
}

export type PurposeWorld = Awaited<ReturnType<typeof purposeWorld>>;
export type WorldUser = PurposeWorld['victim'];

/** Turns on a second factor for `who`; returns the TOTP secret and the recovery codes. */
export async function enroll(w: PurposeWorld, who: WorldUser) {
  const started = await w.app.twoFactor.enroll({ session: who.session, meta: freshMeta() });

  if (!started.ok) throw new Error(`enroll failed: ${started.reason}`);

  const code = totpCode(decodeBase32IgnorePadding(started.value.secret), timeStep(w.clock.now()));

  const confirmed = await w.app.twoFactor.confirmEnrollment({
    session: who.session,
    code,
    meta: freshMeta(),
  });

  if (!confirmed.ok) throw new Error(`confirm failed: ${confirmed.reason}`);

  w.clock.advance(30_000);

  return { secret: started.value.secret, recoveryCodes: confirmed.value.recoveryCodes };
}

/** What a door said: a result, a plain verdict, or the value a cookie reader found. */
export type Answer = unknown;

/** True when the door let the value through. */
export function accepted(answer: Answer): boolean {
  if (answer === null || answer === undefined || answer === false) return false;
  if (typeof answer !== 'object') return true;

  const record = answer as Record<string, unknown>;

  if (record['ok'] === false) return false;

  // A door that answers with a negative verdict refused it.
  const value = (record['ok'] === true ? record['value'] : record) as Record<
    string,
    unknown
  > | null;

  return !(value !== null && typeof value === 'object' && value['revoked'] === false);
}

export interface Door {
  readonly name: string;
  /** Whether the door let the value through, for a door whose refusals are not plain (`accepted` otherwise). */
  readonly passes?: (answer: Answer) => boolean;
  /** Presents `value`, with `who`'s session where the door takes one. */
  knock(w: PurposeWorld, value: string, who: WorldUser): unknown;
}

const cookie = (name: string, value: string) => `${name}=${value}`;

/** Every door that reads a credential. */
export const DOORS = {
  session: {
    name: 'the session cookie (validateRequest)',
    knock: (w, value) => w.app.validateRequest({ token: value, meta: freshMeta() }),
  },
  sessionCookieName: {
    name: 'the session cookie name, with the value under every other cookie name (readSessionToken)',
    knock: (w, value) =>
      w.app.readSessionToken(
        ['__Host-csrf', 'device', 'auth', 'token', 'session', 'api_key']
          .map((name) => cookie(name, value))
          .join('; '),
      ),
  },
  deviceCookie: {
    name: 'the trusted-device cookie (verifyDevice)',
    knock: async (w, value, who) =>
      w.core.verifyDevice(who.userId, await w.stores.sessions.getEpoch(who.userId), value),
  },
  sessionHandle: {
    name: 'a session handle (sessions.revoke)',
    knock: (w, value, who) =>
      w.app.sessions.revoke({ session: who.session, handle: value, meta: freshMeta() }),
  },
  csrf: {
    name: 'the CSRF header and cookie, with the server secret as the CSRF secret (verifyCsrfToken)',
    knock: (_, value) =>
      verifyCsrfToken({
        cookieToken: value,
        headerToken: value,
        binding: BINDING,
        secrets: [new TextEncoder().encode(SECRET)],
      }),
  },
  verifyEmailLink: {
    name: 'the email verification link (verifyEmailLink)',
    knock: (w, value, who) =>
      w.app.verifyEmailLink({ token: value, session: who.session, meta: freshMeta() }),
  },
  inspectReset: {
    name: 'the reset page check (inspectPasswordReset)',
    knock: (w, value) => w.app.inspectPasswordReset({ token: value, meta: freshMeta() }),
  },
  resetLink: {
    name: 'the reset link (resetPassword)',
    knock: (w, value) =>
      w.app.resetPassword({ token: value, password: NEW_PASSWORD, meta: freshMeta() }),
  },
  resetTicket: {
    name: 'the reset ticket in code mode (resetPassword)',
    knock: (w, value) =>
      w.codeApp.resetPassword({ token: value, password: NEW_PASSWORD, meta: freshMeta() }),
  },
  // The code and recovery doors check the shape before any purpose-bound HMAC:
  // a value that is not 6 to 9 digits, or not 10 recovery code symbols, is
  // refused there, so no other credential here reaches their comparison whoever
  // knocks (most knockers also hold no live code or factor). One lookup is not
  // behind that check: with `importedRecoveryCodes` on, `proofs.ts` also looks
  // the raw input up as an imported recovery code hash, which does not depend
  // on any purpose. A181 covers what the shape check cannot: a well-shaped code
  // or recovery code HMAC made under another key, inside a rotation window too.
  resetCode: {
    name: 'the reset code (verifyPasswordResetCode)',
    knock: (w, value, who) =>
      w.codeApp.verifyPasswordResetCode({ email: who.email, code: value, meta: freshMeta() }),
  },
  confirmEmailChange: {
    name: 'the email change link (confirmEmailChangeLink)',
    knock: (w, value, who) =>
      w.app.confirmEmailChangeLink({ token: value, session: who.session, meta: freshMeta() }),
  },
  revertEmailChange: {
    name: 'the email revert link (revertEmailChange)',
    knock: (w, value) => w.app.revertEmailChange({ token: value, meta: freshMeta() }),
  },
  inspectDeletionCancel: {
    name: 'the deletion cancel page (accounts.inspectDeletionCancel)',
    knock: (w, value) => w.app.accounts.inspectDeletionCancel({ token: value, meta: freshMeta() }),
  },
  cancelDeletion: {
    name: 'the deletion cancel link (accounts.cancelDeletion)',
    knock: (w, value) => w.app.accounts.cancelDeletion({ token: value, meta: freshMeta() }),
  },
  challenge: {
    name: 'the login challenge (twoFactor.verifyChallenge)',
    knock: (w, value) =>
      w.app.twoFactor.verifyChallenge({
        challenge: value,
        proof: { kind: 'totp', code: '000000' },
        meta: freshMeta(),
      }),
  },
  enrollByChallenge: {
    name: 'the enrollment challenge (twoFactor.enroll)',
    knock: (w, value) => w.app.twoFactor.enroll({ challenge: value, meta: freshMeta() }),
  },
  recoveryCode: {
    name: 'a recovery code as the proof of a step-up (twoFactor.stepUp)',
    knock: (w, value, who) =>
      w.app.twoFactor.stepUp({
        session: who.session,
        proof: { kind: 'recovery-code', code: value },
        meta: freshMeta(),
      }),
  },
  oauthState: {
    name: 'the OAuth state, in the cookie and the query (oauth.callback)',
    // A state it finds goes on to the provider, which refuses the made-up code.
    passes: (answer) =>
      accepted(answer) || !/^state_/u.test(String((answer as { reason?: unknown }).reason)),
    knock: (w, value) => {
      const filler = 'f'.repeat(64);

      return w.app.oauth.callback({
        provider: 'acme',
        params: { state: value, code: 'code' },
        cookieHeader: cookie(w.app.oauth.stateCookieName(), `${value}.${filler}.${filler}`),
        session: null,
        meta: freshMeta(),
      });
    },
  },
  apiKey: {
    name: 'an API key, in the Authorization header (apiKeys.verify)',
    knock: (w, value) =>
      w.app.apiKeys.verify({ headers: { authorization: `Bearer ${value}` }, meta: freshMeta() }),
  },
  apiKeyElsewhere: {
    name: 'an API key, in every request header but Authorization (apiKeys.verify)',
    knock: (w, value) =>
      w.app.apiKeys.verify({
        headers: {
          cookie: cookie('session', value),
          'x-api-key': value,
          'x-auth-token': value,
          'x-csrf-token': value,
          'proxy-authorization': `Bearer ${value}`,
        },
        meta: freshMeta(),
      }),
  },
  revokeLeaked: {
    name: 'a leak report (apiKeys.revokeLeaked)',
    knock: (w, value) => w.app.apiKeys.revokeLeaked({ token: value, meta: freshMeta() }),
  },
  apiKeyGrant: {
    name: 'an API key creation grant (apiKeys.createFromGrant)',
    knock: (w, value) => w.app.apiKeys.createFromGrant({ grant: value, meta: freshMeta() }),
  },
  devicePoll: {
    name: 'the device code (deviceCode.poll)',
    // A live login it finds answers that it is still waiting.
    passes: (answer) =>
      accepted(answer) || (answer as { error?: unknown }).error === 'authorization_pending',
    knock: (w, value) => {
      w.clock.advance(10_000);

      return w.app.deviceCode.poll({ clientId: CLIENT, deviceCode: value, meta: freshMeta() });
    },
  },
  deviceLookup: {
    name: 'the user code (deviceCode.lookup)',
    knock: (w, value, who) =>
      w.app.deviceCode.lookup({ session: who.session, userCode: value, meta: freshMeta() }),
  },
  invitation: {
    name: 'an invitation link (invitations.accept)',
    knock: (w, value, who) =>
      w.app.invitations.accept({ session: who.session, token: value, meta: freshMeta() }),
  },
} satisfies Record<string, Door>;

export type DoorName = keyof typeof DOORS;

/** A CSRF token for the binding the CSRF door checks. */
export const csrfToken = () => createCsrfToken(new TextEncoder().encode(SECRET), BINDING);

/** Whether `door` let the value through. */
export function passes(door: DoorName, answer: Answer): boolean {
  const own: Door = DOORS[door];

  return own.passes ? own.passes(answer) : accepted(answer);
}

/** A credential the app handed out, its owner, and the doors made for it. */
export interface Credential {
  readonly value: string;
  /** Whose session a door that takes one is given: the owner's, the strongest case. */
  readonly owner: WorldUser;
  readonly doors: readonly DoorName[];
}

const tokenIn = (url: string | undefined) => (url ?? '').split('#')[1] ?? '';

/**
 * One of every credential the app hands out, each minted through its real
 * flow, by kind. Each owner gets an account of its own, so no flow replaces
 * another's token (one live reset per user, one email change per user).
 */
export async function mintCredentials(w: PurposeWorld) {
  const { app, codeApp, mailer, victim } = w;
  const meta = freshMeta;

  // Mailed proofs.
  const unverified = await w.user('vera@example.com', false);
  const verify = tokenIn(mailer.last('verify-email')?.url);

  const resetOwner = await w.user('rita@example.com');

  await app.requestPasswordReset({ email: resetOwner.email, meta: meta() });
  await app.flush();

  const resetLink = tokenIn(mailer.last('password-reset')?.url);
  const codeOwner = await w.user('cody@example.com');

  await codeApp.requestPasswordReset({ email: codeOwner.email, meta: meta() });
  await codeApp.flush();

  const resetCode = mailer.last('password-reset-code')?.code ?? '';
  const ticketOwner = await w.user('tess@example.com');

  await codeApp.requestPasswordReset({ email: ticketOwner.email, meta: meta() });
  await codeApp.flush();

  const ticketed = await codeApp.verifyPasswordResetCode({
    email: ticketOwner.email,
    code: mailer.last('password-reset-code')?.code ?? '',
    meta: meta(),
  });

  if (!ticketed.ok) throw new Error(`reset code failed: ${ticketed.reason}`);

  const changeOwner = await w.user('dan@example.com');

  await app.requestEmailChange({
    session: changeOwner.session,
    newEmail: 'dan.new@example.com',
    meta: meta(),
  });

  await app.flush();

  const emailChange = tokenIn(mailer.last('email-change-confirm')?.url);
  const revertOwner = await w.user('erin@example.com');

  await app.requestEmailChange({
    session: revertOwner.session,
    newEmail: 'erin.new@example.com',
    meta: meta(),
  });

  await app.flush();

  const confirmed = await app.confirmEmailChangeLink({
    token: tokenIn(mailer.last('email-change-confirm')?.url),
    session: revertOwner.session,
    meta: meta(),
  });

  if (!confirmed.ok) throw new Error(`email change failed: ${confirmed.reason}`);

  await app.flush();

  const revert = tokenIn(
    (mailer.last('email-changed') as { revertUrl?: string } | undefined)?.revertUrl,
  );

  // A deletion with a grace period: the link that cancels it.
  const deletionOwner = await w.user('del@example.com');

  const requested = await app.accounts.requestDeletion({
    session: deletionOwner.session,
    meta: meta(),
  });

  if (!requested.ok) throw new Error(`deletion request failed: ${requested.reason}`);

  await app.flush();

  const cancelDeletion = tokenIn(
    (mailer.last('account-deletion-requested') as { cancelUrl?: string } | undefined)?.cancelUrl,
  );

  // The second factor: a login challenge and a recovery code.
  const factorOwner = await w.user('carol@example.com');
  const { secret, recoveryCodes } = await enroll(w, factorOwner);
  const login = await app.login({ email: factorOwner.email, password: PASSWORD, meta: meta() });

  if (!login.ok || login.value.kind !== 'challenge') throw new Error('expected a challenge');

  // API keys: a key and a creation grant.
  const key = await app.apiKeys.create({
    session: victim.session,
    name: 'CI',
    scopes: ['repo:read'],
    expiresIn: '30d',
    meta: meta(),
  });

  if (!key.ok) throw new Error(`key failed: ${key.reason}`);

  const grant = await app.apiKeys.authorizeCreation({
    session: victim.session,
    name: 'CLI',
    scopes: ['repo:read'],
    expiresIn: '30d',
    meta: meta(),
  });

  if (!grant.ok || grant.value.grant === null) throw new Error('grant failed');

  // A device login, an OAuth flow and an invitation.
  const started = await app.deviceCode.start({
    clientId: CLIENT,
    deviceName: 'build-box',
    scopes: ['repo:read'],
    meta: meta(),
  });

  if (!started.ok) throw new Error(`device start failed: ${started.reason}`);

  const flow = await app.oauth.authorize({ provider: 'acme', meta: meta() });

  if (!flow.ok) throw new Error(`authorize failed: ${flow.reason}`);

  const invitee = await w.user('ivy@example.com');

  const invited = await app.invitations.create({
    session: victim.session,
    scope: 'org_1',
    email: invitee.email,
    payload: { role: 'member' },
    meta: meta(),
  });

  if (!invited.ok) throw new Error('invite failed');

  const invitation = tokenIn((mailer.last('invitation') as { url?: string } | undefined)?.url);

  const credentials = {
    'session token': { value: victim.token, owner: victim, doors: ['session'] },
    'trusted-device cookie': {
      value: victim.deviceCookie,
      owner: victim,
      doors: ['deviceCookie'],
    },
    'session handle': {
      value: app.sessions.handle(victim.session.id),
      owner: victim,
      doors: ['sessionHandle'],
    },
    'CSRF token': { value: csrfToken(), owner: victim, doors: ['csrf'] },
    'email verification link': {
      value: verify,
      owner: unverified,
      doors: ['verifyEmailLink'],
    },
    'password reset link': {
      value: resetLink,
      owner: resetOwner,
      doors: ['inspectReset', 'resetLink'],
    },
    'password reset code': { value: resetCode, owner: codeOwner, doors: ['resetCode'] },
    'password reset ticket': {
      value: ticketed.value.ticket,
      owner: ticketOwner,
      doors: ['resetTicket'],
    },
    'email change link': {
      value: emailChange,
      owner: changeOwner,
      doors: ['confirmEmailChange'],
    },
    'email revert link': { value: revert, owner: revertOwner, doors: ['revertEmailChange'] },
    'deletion cancel link': {
      value: cancelDeletion,
      owner: deletionOwner,
      doors: ['inspectDeletionCancel', 'cancelDeletion'],
    },
    'login challenge': {
      value: login.value.challenge,
      owner: factorOwner,
      doors: ['challenge'],
    },
    'recovery code': {
      value: recoveryCodes[0] ?? '',
      owner: factorOwner,
      doors: ['recoveryCode'],
    },
    'API key': { value: key.value.token, owner: victim, doors: ['apiKey', 'revokeLeaked'] },
    'API key creation grant': {
      value: grant.value.grant,
      owner: victim,
      doors: ['apiKeyGrant'],
    },
    'device code': { value: started.value.deviceCode, owner: victim, doors: ['devicePoll'] },
    'device user code': {
      value: started.value.userCode,
      owner: victim,
      doors: ['deviceLookup'],
    },
    'OAuth state': { value: flow.value.state, owner: victim, doors: ['oauthState'] },
    'invitation link': { value: invitation, owner: invitee, doors: ['invitation'] },
  } satisfies Record<string, Credential>;

  return { credentials, totpSecret: secret };
}

export type CredentialName = keyof Awaited<ReturnType<typeof mintCredentials>>['credentials'];

/** One credential presented at one door made for another. */
export interface Knock {
  readonly credential: CredentialName;
  readonly door: DoorName;
  readonly answer: Answer;
  /** What the door threw, when it threw instead of answering. */
  readonly thrown: unknown;
}

/** Presents every credential at every door not made for it, as its owner. */
export async function knockEverywhere(w: PurposeWorld) {
  const { credentials, totpSecret } = await mintCredentials(w);
  const knocks: Knock[] = [];

  for (const [credential, { value, owner, doors }] of Object.entries(credentials) as [
    CredentialName,
    Credential,
  ][]) {
    for (const door of Object.keys(DOORS) as DoorName[]) {
      if (doors.includes(door)) continue;

      try {
        knocks.push({
          credential,
          door,
          answer: await DOORS[door].knock(w, value, owner),
          thrown: null,
        });
      } catch (error) {
        knocks.push({ credential, door, answer: null, thrown: error });
      }
    }
  }

  await w.app.flush();

  return { credentials, totpSecret, knocks };
}

/**
 * Presents a credential at one of its own doors, as its owner would: the
 * login challenge with the right TOTP code (the door's own knock sends a
 * wrong one), everything else as the door's knock.
 */
export function ownDoor(
  w: PurposeWorld,
  credential: Credential,
  door: DoorName,
  totpSecret: string,
): unknown {
  if (door !== 'challenge') return DOORS[door].knock(w, credential.value, credential.owner);

  return w.app.twoFactor.verifyChallenge({
    challenge: credential.value,
    proof: {
      kind: 'totp',
      code: totpCode(decodeBase32IgnorePadding(totpSecret), timeStep(w.clock.now())),
    },
    meta: freshMeta(),
  });
}
