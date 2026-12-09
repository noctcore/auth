// Every page the app sends a browser to. A redirect names one of these
// constants or the same path as a literal (`redirect('/account')`, which the
// redirect lint rule can read), never a path read from a request, so there is
// no return path an attacker could point somewhere else.
export const ROUTES = {
  home: '/',
  signIn: '/login',
  secondFactor: '/login/second-factor',
  register: '/register',
  forgotPassword: '/reset',
  resetPassword: '/reset-password',
  verifyEmail: '/verify-email',
  account: '/account',
  githubSignIn: '/auth/github',
} as const;

/** The scopes an API key may hold: the allowlist of the API keys plugin. */
export const ACCOUNT_SCOPES: readonly string[] = ['account:read'];
