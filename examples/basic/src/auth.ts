// Builds the one `auth` object: the stores, the password hasher and every
// plugin. The routes in `routes/` only call what this returns.
import { createAuth } from '@noctcore/auth';
import { apiKeys } from '@noctcore/auth/api-keys';
import { argon2id } from '@noctcore/auth/argon2';
import { deviceCode } from '@noctcore/auth/device-code';
import { invitations } from '@noctcore/auth/invitations';
import { membership } from '@noctcore/auth/membership';
import { discord, github, google, oauth, oidc, type OAuthProvider } from '@noctcore/auth/oauth';
import { twoFactor } from '@noctcore/auth/two-factor';
import {
  PrismaApiKeyStore,
  PrismaInvitationStore,
  PrismaMembershipStore,
  PrismaProviderAccountStore,
  PrismaTwoFactorStore,
  prismaStores,
} from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';
import { aesGcmCipher } from './cipher';
import type { AppOptions } from './options';
import { mayManage, ROLES } from './roles';

/** What a CLI may ask for; each must also be on the API key allowlist. */
export const CLI_SCOPES = ['repo:read', 'repo:write'];

export function buildAuth(options: AppOptions) {
  const secret = new TextEncoder().encode(options.secret);

  const { users, tokens } = prismaStores({
    delegate: options.prisma.user,
    tokenDelegate: options.prisma.authToken,
  });

  const { sessions, counters } = redisStores(options.redis, {
    prefix: options.redisPrefix ?? 'example:',
  });

  // Who belongs to which organisation, written only through this store.
  const members = new PrismaMembershipStore({
    client: options.prisma,
    member: options.prisma.authMember,
    scope: options.prisma.authMemberScope,
  });

  // Every provider goes through the same plugin and the same linking rules.
  const named = options.providers ?? {};

  const providers: OAuthProvider[] = [
    ...(options.oidc
      ? [
          oidc({
            id: 'idp',
            issuer: options.oidc.issuer,
            clientId: options.oidc.clientId,
            clientSecret: options.oidc.clientSecret,
            redirectUri: options.oidc.redirectUri,
          }),
        ]
      : []),
    ...(named.google ? [google(named.google)] : []),
    ...(named.github ? [github(named.github)] : []),
    ...(named.discord ? [discord(named.discord)] : []),
  ];

  const oauthFetch = named.fetch ?? options.oidc?.fetch;

  // Provider accounts, keyed on the provider and its subject, never the address.
  const oauthPlugin = providers.length
    ? oauth({
        store: new PrismaProviderAccountStore({
          client: options.prisma,
          account: options.prisma.authProviderAccount,
          owner: options.prisma.authProviderAccountOwner,
        }),
        providers,
        returnTo: { allowed: ['/app/', '/settings'] },
        ...(oauthFetch ? { http: { fetch: oauthFetch } } : {}),
      })
    : null;

  // Keys for CLIs, made only through a device login here. Every signed-in
  // user may hold the CLI scopes; a real app asks its own permission model.
  const keys = apiKeys({
    store: new PrismaApiKeyStore(options.prisma.authApiKey),
    prefix: 'example',
    scopes: CLI_SCOPES,
    permits: ({ scope }) => CLI_SCOPES.includes(scope),
    isActive: 'no-disabled-accounts',
  });

  const linkVerification = options.emailVerification === 'link';

  const auth = createAuth({
    stores: { users, tokens, sessions, counters },
    password: { hasher: argon2id(), breachCheck: false },
    session: { cookie: { secure: options.secureCookies } },
    secret,
    ...(options.clock ? { clock: options.clock } : {}),
    // The core runs one verification kind per app: an 8-digit code (default) or a link.
    ...(linkVerification ? { emailVerification: { kind: 'link' as const } } : {}),
    // Every link carries its token in the fragment, never a query string: the
    // browser sends a fragment to no server, log or Referer header.
    urls: {
      resetPassword: (token) => `${options.origin}/reset-password#${token}`,
      verifyEmail: (token) => `${options.origin}/verify-email#${token}`,
      revertEmailChange: (token) => `${options.origin}/revert-email-change#${token}`,
    },
    mailer: options.mailer,
    plugins: [
      // TOTP with recovery codes, trusted devices and step-up. Nobody is forced
      // to enrol (no `required`): a user turns it on from settings.
      twoFactor({
        store: new PrismaTwoFactorStore({
          factor: options.prisma.authTwoFactor,
          recoveryCodes: options.prisma.authRecoveryCodes,
          trustedDevice: options.prisma.authTrustedDevice,
          stepUp: options.prisma.authStepUp,
        }),
        cipher: aesGcmCipher(new Map([['k1', Buffer.from(options.twoFactorKey, 'base64')]]), 'k1'),
        issuer: 'Example',
      }),
      membership({
        store: members,
        // The last owner or admin of an organisation can be neither demoted nor removed.
        adminRoles: ['owner', 'admin'],
        canManage: ({ actor, action, from, to }) => {
          // Nobody is added by user id here: members join through an invitation.
          if (action === 'add') return false;

          return mayManage(actor.role, from, to);
        },
        // Roles are read from the store on every request and never copied into
        // sessions, so a role change has no session to revoke.
      }),
      invitations({
        store: new PrismaInvitationStore({
          client: options.prisma,
          invitation: options.prisma.authInvitation,
        }),
        // The same role ceiling as the membership guards, read from the store
        // on every call: owners and admins may invite, list and revoke, only
        // with a role the app knows, and only an owner may invite an owner.
        // Revoke carries no role to compare, so any admin may withdraw any
        // pending invitation, an owner-role one included (policy choice: it
        // grants nothing, and the owner can invite again).
        authorize: async ({ user, scope, payload }) => {
          const actor = await members.findMember(scope, user.id);
          const role = payload?.['role'];

          if (!actor || (payload !== undefined && !ROLES.has(role ?? ''))) return false;

          return mayManage(actor.role, undefined, role);
        },
        // What accepting means here: a seat with the invited role.
        onAccept: async ({ user, invitation }) => {
          await members.addMember({
            scope: invitation.scope,
            userId: user.id,
            role: invitation.payload['role'] ?? 'member',
          });
        },
        url: (token) => `${options.origin}/invite#${token}`,
      }),
      ...(oauthPlugin ? [oauthPlugin] : []),
      keys,
      // Listed after the keys plugin it mints through.
      deviceCode({
        store: tokens,
        verificationUri: `${options.origin}/device`,
        clients: { 'example-cli': { name: 'Example CLI' } },
        scopes: CLI_SCOPES,
        credential: { kind: 'api-key', apiKeys: keys, expiresIn: '90d' },
        ...(options.deviceInterval === undefined ? {} : { interval: options.deviceInterval }),
      }),
    ],
  });

  // The plugin is optional here, so its flows are typed by hand.
  const oauthFlows = oauthPlugin ? (auth as unknown as { oauth: OAuthFlows }).oauth : null;

  return { auth, users, members, oauthFlows };
}

export type AppAuth = ReturnType<typeof buildAuth>['auth'];
export type Users = ReturnType<typeof buildAuth>['users'];

/** The OAuth plugin's flows (they exist only when a provider is configured). */
export type OAuthFlows = ReturnType<NonNullable<ReturnType<typeof oauth>['flows']>>;
