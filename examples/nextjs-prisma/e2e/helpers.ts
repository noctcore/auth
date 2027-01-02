// What e2e/global-setup.ts made with @noctcore/auth/testing, as the specs
// read it: Playwright hands the setup's environment to the tests.
export const HELPER_USERS = 'E2E_HELPER_USERS';

export interface HelperUsers {
  /** The user the storage state at SIGNED_IN_STATE is signed in as. */
  readonly signedIn: { readonly email: string };
  /** A user with two-step sign-in on, and the key its codes come from. */
  readonly twoStep: {
    readonly email: string;
    readonly password: string;
    readonly totpSecret: string;
  };
}

/** The users the global setup made. Call it inside a test, where the setup's environment is. */
export function helperUsers(): HelperUsers {
  const raw = process.env[HELPER_USERS];

  if (raw === undefined)
    throw new Error(`${HELPER_USERS} is unset: run the specs through playwright.config.ts`);

  return JSON.parse(raw) as HelperUsers;
}
