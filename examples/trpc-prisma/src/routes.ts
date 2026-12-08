// The client's pages, shared by the browser router and the server, which
// answers each of them with the page shell and everything else with 404.
export const ROUTES = {
  home: '/',
  signIn: '/sign-in',
  register: '/register',
  secondFactor: '/second-factor',
  forgotPassword: '/forgot-password',
  resetPassword: '/reset-password',
  verifyEmail: '/verify-email',
  account: '/account',
} as const;

export type RoutePath = (typeof ROUTES)[keyof typeof ROUTES];

const PATHS: ReadonlySet<string> = new Set(Object.values(ROUTES));

export function isRoutePath(path: string): path is RoutePath {
  return PATHS.has(path);
}
