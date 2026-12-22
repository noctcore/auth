// A219: crossing tenants at Microsoft Entra ID.
//
// An app open to several organisations shares one endpoint and one key set
// between all of them, and anyone can open a tenant of their own and issue
// real, signed ID tokens from it. Such a tenant must not sign in where only
// others are admitted, must not speak for another tenant's people, and must
// not claim an address it does not own: its admin can write any address into
// a user's `email`, the owner's of an account here included.
//
// Stopped by: plugins/oauth/entra-id.ts (the issuer is built from the token's
//   own tenant and verified against it, with a key published for that issuer;
//   the tenant must be admitted; the subject carries the tenant; the address
//   is vouched only by `xms_edov`), plugins/oauth/linking.ts (an unvouched
//   address links nothing and creates nothing).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';
import { AuthConfigError } from '../../src';
import { ENTRA_AUTHORITY } from '../../src/plugins/oauth';
import {
  entraApp,
  OID,
  OTHER_TENANT,
  person,
  PERSONAL,
  published,
  TENANT,
} from '../oauth/entra-setup';
import { rsaKey } from '../oauth/fixture-idp';

const issuerOf = (tenant: string) => `${ENTRA_AUTHORITY}/${tenant}/v2.0`;

describe('A219: crossing tenants at Microsoft Entra ID', () => {
  it.each([
    ['a tenant not on the list', { allowedTenants: [TENANT] }, OTHER_TENANT],
    ['another tenant than the one configured', { tenant: TENANT }, OTHER_TENANT],
    ['a personal account', { tenant: 'common' }, PERSONAL],
    ['a personal account on the list', { tenant: 'common', allowedTenants: [PERSONAL] }, PERSONAL],
  ])('refuses %s, before its keys are read', async (_name, options, tenant) => {
    const app = await entraApp(options);

    expect(await app.signInWith(person(tenant))).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'tenant_not_allowed',
    });

    expect(app.requested.filter((url) => url.endsWith('/keys'))).toEqual([]);
    expect(await app.store.find('microsoft', `${tenant}:${OID}`)).toBeNull();
  });

  it('admits the tenant on the list', async () => {
    const app = await entraApp({ allowedTenants: [TENANT] });

    expect(await app.signInWith(person())).toMatchObject({ ok: true });
  });

  it("refuses a token naming a tenant that is not its issuer's", async () => {
    const app = await entraApp({ allowedTenants: [TENANT] });

    expect(await app.signInWith(person(TENANT, { iss: issuerOf(OTHER_TENANT) }))).toMatchObject({
      reason: 'id_token_issuer',
    });
  });

  it("refuses a key Microsoft publishes for another issuer, and takes the shared template's", async () => {
    const app = await entraApp();
    const named = (issuer: unknown) => () => [published(app.entra.key.jwk, issuer)];

    for (const issuer of [issuerOf(PERSONAL), issuerOf(OTHER_TENANT), 42]) {
      app.entra.tweaks.keys = named(issuer);

      expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_key_unknown' });

      app.clock.advance(3_600_000);
    }

    app.entra.tweaks.keys = named(`${ENTRA_AUTHORITY}/{tenantid}/v2.0`);

    expect(await app.signInWith(person())).toMatchObject({ ok: true });
  });

  it.each([
    ENTRA_AUTHORITY,
    'https://login.microsoftonline.us',
    'https://login.partner.microsoftonline.cn',
  ])('refuses a key that names no issuer at %s', async (authority) => {
    const app = await entraApp({ authority });

    app.entra.tweaks.keys = () => [app.entra.key.jwk];

    expect(await app.signInWith(person(TENANT, {}, authority))).toMatchObject({
      reason: 'id_token_key_unknown',
    });
  });

  // `process.env.ENTRA_TENANTS?.split(',')` with the variable unset.
  it('does not open to every tenant when the list is there but undefined', async () => {
    const unset = undefined as readonly string[] | undefined;

    const signIn = async () =>
      (await entraApp({ allowedTenants: unset } as never)).signInWith(person(OTHER_TENANT));

    await expect(signIn()).rejects.toThrow(AuthConfigError);
  });

  it('refuses a token of an admitted tenant made for another app or another flow', async () => {
    const app = await entraApp({ allowedTenants: [TENANT] });

    expect(await app.signInWith(person(TENANT, { aud: 'another-app' }))).toMatchObject({
      reason: 'id_token_audience',
    });

    expect(await app.signInWith(person(TENANT, { nonce: 'f'.repeat(64) }))).toMatchObject({
      reason: 'id_token_nonce',
    });
  });

  it('refuses a token signed with a key that is not published', async () => {
    const app = await entraApp();

    app.entra.tweaks.signWith = (await rsaKey('forged')).privateKey;

    expect(await app.signInWith(person())).toMatchObject({ reason: 'id_token_signature' });
  });

  it("refuses a callback `iss` of another tenant, and takes the token's", async () => {
    const app = await entraApp();

    expect(
      await app.signInWith(person(), (params) => params.set('iss', issuerOf(OTHER_TENANT))),
    ).toMatchObject({ reason: 'response_issuer' });

    expect(
      await app.signInWith(person(), (params) => params.set('iss', issuerOf(TENANT))),
    ).toMatchObject({ ok: true });
  });

  it('keeps two tenants with the same object id apart', async () => {
    const app = await entraApp();
    const first = await app.signInWith(person());
    const second = await app.signInWith(person(OTHER_TENANT, { email: 'eve@example.com' }));

    expect(first).toMatchObject({ ok: true, value: { created: true } });
    expect(second).toMatchObject({ ok: true, value: { created: true } });
  });

  it.each([undefined, false, 'true', '1', 1])(
    'neither links nor creates by an address with xms_edov %j',
    async (xms_edov) => {
      const app = await entraApp();

      await app.passwordUser('ada@example.com');

      expect(await app.signInWith(person(OTHER_TENANT, { xms_edov }))).toMatchObject({ ok: false });

      expect(
        await app.signInWith(person(OTHER_TENANT, { xms_edov, email: 'nobody@example.com' })),
      ).toMatchObject({ ok: false });

      expect(await app.store.find('microsoft', `${OTHER_TENANT}:${OID}`)).toBeNull();
    },
  );
});
