/** The published packages and where to go next. Keep in step with packages/ (scripts/landing-packages.test.ts checks it). */
export const PACKAGES = [
  {
    name: '@noctcore/auth',
    what: 'The core: sessions, passwords, tokens, throttling, CSRF and every flow, plus the two-factor, OAuth and OIDC, API key and device-code plugins. Pure TypeScript, no I/O of its own.',
  },
  { name: '@noctcore/auth-redis', what: 'Session and counter stores on ioredis, plus the two-factor, membership and invitation stores.' },
  { name: '@noctcore/auth-prisma', what: 'User, token and plugin stores on Prisma, PostgreSQL session stores, and the schema to merge.' },
  { name: '@noctcore/auth-drizzle', what: 'The same stores on Drizzle ORM, with table definitions and a migration check.' },
  { name: '@noctcore/auth-nestjs', what: 'A NestJS module: a closed-by-default session guard, CSRF middleware and decorators.' },
  { name: '@noctcore/auth-trpc', what: 'tRPC middlewares: a session context, closed procedures, CSRF on mutations and safe error mapping.' },
  { name: '@noctcore/auth-nextjs', what: 'Next.js App Router helpers: sessions in Server Components, guarded Server Actions and Route Handlers.' },
];
