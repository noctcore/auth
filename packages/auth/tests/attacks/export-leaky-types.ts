// Fixtures for the type walk of A241 (`./export-walk.ts`, over the trees
// `./export-type-tree.ts` reads): the account export's document type with one
// secret field added, each the way a change to `src/ports/account-export.ts`
// could add it. The A241 test fails unless the walk flags every one. Nothing
// imports them.
import type {
  AccountExport,
  ExportedProfile,
  ExportedSession,
  ExportedTwoFactor,
} from '../../src/ports/account-export';

/** The password hash beside the address. */
export type WithPasswordHash = Omit<AccountExport, 'profile'> & {
  readonly profile: ExportedProfile & { readonly passwordHash: string };
};

/** A session by its store key as well as its handle. */
export type WithSessionId = Omit<AccountExport, 'sessions'> & {
  readonly sessions: readonly (ExportedSession & { readonly sessionId: string })[];
};

/** The recovery codes themselves, not only how many are left. */
export type WithRecoveryCodes = Omit<AccountExport, 'twoFactor'> & {
  readonly twoFactor: (ExportedTwoFactor & { readonly recoveryCodes: readonly string[] }) | null;
};

/** A provider's access token beside its kept state. */
export type WithAccessToken = Omit<AccountExport, 'providerAccounts'> & {
  readonly providerAccounts:
    | readonly {
        readonly provider: string;
        readonly accessToken: string | null;
      }[]
    | null;
};

/** The TOTP seed, in a nested object. */
export type WithTotpSeed = Omit<AccountExport, 'twoFactor'> & {
  readonly twoFactor: { readonly factor: { readonly seed: string } } | null;
};
