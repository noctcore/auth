// Ties the Build guides that follow the Build template (see
// src/components/docs/README.md) to their code samples and to the package:
// the page order, the wiring diagrams' steps and codes, and the anchors other
// pages link to. Add a guide to GUIDES when it moves to the template.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'bun:test';
import { DIAGRAMS, REPO, SITE, source } from './learn-checks';
import { securityHeaders } from '../../examples/trpc-prisma/src/server/security-headers';

const BUILD = join(SITE, 'src/content/docs/build');

/** Each guide on the template, with its wiring diagram and the anchors linked from elsewhere. */
const GUIDES = {
  'node-server': { diagram: 'NodeServerWiring', anchors: ['csrf'] },
  nextjs: {
    diagram: 'NextjsWiring',
    anchors: ['options', 'client-ip-and-trustedhops', 'guard-options-and-refusal-codes'],
  },
  trpc: {
    diagram: 'TrpcWiring',
    anchors: [
      'the-router',
      'the-client',
      'verification-links',
      'rate-limit-tiers-per-user-keys-and-exemptions',
    ],
  },
  'trpc-spa': { diagram: 'TrpcSpaWiring', anchors: ['the-security-headers'] },
} as const;

const guide = (slug: string) => readFileSync(join(BUILD, `${slug}.mdx`), 'utf8');
const diagram = (name: string) => readFileSync(join(DIAGRAMS, `${name}.astro`), 'utf8');
const sample = (path: string) => readFileSync(join(SITE, 'snippets/build', path), 'utf8');

/** The slug Starlight gives a heading. */
const slugOf = (heading: string) =>
  heading
    .toLowerCase()
    .replace(/[^a-z0-9 -]/gu, '')
    .trim()
    .replace(/ +/gu, '-');

/** Positions of `needles` in `text`; each must be there. */
function positions(text: string, needles: readonly string[]): number[] {
  return needles.map((needle) => {
    const at = text.indexOf(needle);

    expect(at, needle).toBeGreaterThan(-1);

    return at;
  });
}

const ascending = (values: readonly number[]) =>
  values.every((value, i) => i === 0 || value > (values[i - 1] ?? -1));

describe('Build guide template', () => {
  for (const [slug, { diagram: name, anchors }] of Object.entries(GUIDES)) {
    const text = guide(slug);

    it(`${slug}: summary, wiring diagram, steps and "Check it works", in that order`, () => {
      expect(
        ascending(
          positions(text, [
            '<GuideSummary>',
            '## How the pieces fit',
            `<${name} />`,
            '## Build it',
            '<Steps>',
            '</Steps>',
            '## Check it works',
          ]),
        ),
      ).toBe(true);
      expect(text).toContain(`import ${name} from '../../../components/docs/diagrams/${name}.astro';`);

      for (const slot of ['build', 'needs', 'check']) expect(text).toContain(`slot="${slot}"`);
    });

    it(`${slug}: shows every sample it imports, and keeps the anchors other pages link to`, () => {
      for (const [, variable] of text.matchAll(/^import (\w+) from '[^']+\?raw';$/gmu)) {
        expect(text).toContain(`code={${variable}}`);
      }

      const slugs = [...text.matchAll(/^ *(?:\d+\. +)?#{2,4} (.+)$/gmu)].map((m) => slugOf(m[1] ?? ''));

      for (const anchor of anchors) expect(slugs).toContain(anchor);
    });
  }
});

describe('Node server wiring diagram', () => {
  const drawing = diagram('NodeServerWiring');
  const server = sample('node-server/server.ts');
  const auth = sample('node-server/auth.ts');

  it('draws the steps of handle() in the order server.ts runs them', () => {
    const steps = [...drawing.matchAll(/\{ code: '([^']+)', note:/gu)].map((m) => m[1] ?? '');

    expect(steps).toEqual(['clientIp', 'validateRequest', 'csrfAllowed', 'switch (route)']);
    expect(ascending(positions(server, steps.map((s) => (s.startsWith('switch') ? s : `${s}(`)))))
      .toBe(true);
  });

  it('refuses where server.ts does: a 403 forbidden when CSRF fails', () => {
    expect(server).toContain("if (!csrfOk) return send(res, 403, { error: { code: 'forbidden' } });");
    expect(drawing).toContain("const REFUSAL = '403 forbidden';");
  });

  it('names what buildAuth holds as auth.ts writes it', () => {
    for (const code of ['redisStores', 'prismaStores']) expect(auth).toContain(`${code}(`);
    expect(auth).toMatch(/^ {4}mailer,$/mu);
    expect(auth).toMatch(/^ {4}logger,$/mu);
    expect(auth).toContain('export function buildAuth(mailer: Mailer)');
    expect(drawing).toContain("const AUTH_CODE = 'buildAuth(mailer)';");
  });
});

describe('tRPC wiring diagram', () => {
  const drawing = diagram('TrpcWiring');
  const router = sample('trpc/router.ts');
  const client = readFileSync(join(REPO, 'examples/trpc-prisma/src/client/trpc.ts'), 'utf8');
  const middlewares = source('auth-trpc/src/middlewares.ts');
  const errors = source('auth-trpc/src/errors.ts');

  it('splits mutations and queries the way the kit\'s client does', () => {
    expect(client).toContain("condition: (op) => op.type === 'mutation',");
    expect(client).toContain('true: httpLink(');
    expect(client).toContain('false: httpBatchStreamLink(');
  });

  it('draws the chains of login and exportData from router.ts', () => {
    expect(router).toMatch(/login: publicProcedure\s+\.use\(writesCookies\)/u);
    expect(router).toMatch(
      /exportData: protectedProcedure\s+\.use\(freshAuth\('\w+'\)\)\s+\.use\(rateLimited\(/u,
    );
    expect(drawing).toContain("procedure: 'login',");
    expect(drawing).toContain("procedure: 'exportData',");
  });

  it('labels each check with the public code middlewares.ts refuses with', () => {
    expect(middlewares).toContain("throw toTRPCError(fail('forbidden', 'csrf'));");
    expect(middlewares).toContain("throw toTRPCError(fail('session_expired', 'no_session'));");
    expect(middlewares).toContain("throw toTRPCError(fail('fresh_auth_required', 'stale'));");
    expect(middlewares).toMatch(/fail\('rate_limited', `rate_limited:trpc:/u);

    const refusals = [...drawing.matchAll(/refusal: '([a-z_]+)[',]/gu)].map((m) => m[1] ?? '');

    expect(new Set(refusals)).toEqual(
      new Set(['forbidden', 'internal', 'session_expired', 'fresh_auth_required', 'rate_limited']),
    );

    for (const code of refusals.filter((c) => c !== 'internal')) {
      expect(errors).toContain(`  ${code}: '`);
    }
  });
});

describe('Next.js wiring diagram', () => {
  const drawing = diagram('NextjsWiring');
  const proxy = sample('nextjs/proxy.ts');
  const action = source('auth-nextjs/src/action.ts');
  const state = source('auth-nextjs/src/state.ts');
  const route = source('auth-nextjs/src/route.ts');

  it('draws the checks in the order action.ts and state.ts run them', () => {
    const steps = [...drawing.matchAll(/\{\s*code: '([^']+)',\s*notes:/gu)].map((m) => m[1] ?? '');

    expect(steps).toEqual(['presenceProxy', 'csrfAllowed', 'validateRequest', 'guard']);
    expect(ascending(positions(action, ['csrfAllowed(scope', '= await resolveState<', 'guard(state']))).toBe(
      true,
    );
    expect(ascending(positions(state, ['auth.validateRequest(', 'users.findById(']))).toBe(true);
  });

  it('labels each check with the codes the package refuses with', () => {
    const codes = [...state.matchAll(/^ {2}\| '([a-z_]+)'/gmu)].map((m) => m[1] ?? '');
    const refusals = [...drawing.matchAll(/refusals: \[([^\]]*)\]/gu)].flatMap((m) =>
      [...(m[1] ?? '').matchAll(/'([a-z_]+)'/gu)].map((c) => c[1] ?? ''),
    );

    expect(codes).toContain('internal');
    expect(new Set(refusals)).toEqual(new Set(codes.filter((code) => code !== 'internal')));
    expect(action).toContain("return { ok: false, refusal: refuse('forbidden') };");
    expect(state).toContain("if (!signedIn) return refuse('session_expired');");
    expect(route).toContain('session_expired: 401,');
    expect(drawing).toContain("const BYPASS_REFUSAL = 'refused: session_expired';");
  });

  it('reads the proxy from proxy.ts, and names the helpers the samples call', () => {
    expect(proxy).toMatch(/nextAuth\.presenceProxy\(\{ protect: \[[^\]]+\], signIn: '\/\w+' \}\)/u);
    expect(drawing).toContain("/signIn: '([^']+)'/u.exec(proxyTs)");
    expect(sample('nextjs/app/account/page.tsx')).toContain('await nextAuth.requireSession()');
    expect(sample('nextjs/app/account/actions.ts')).toContain('nextAuth.action(');
    expect(sample('nextjs/app/api/me/route.ts')).toContain('nextAuth.route(');

    for (const code of ['presenceProxy', 'requireSession()', 'action(body)', 'route(handler)']) {
      expect(drawing).toContain(`code: '${code}'`);
    }
  });
});

describe('tRPC browser app wiring diagram', () => {
  const drawing = diagram('TrpcSpaWiring');
  const kit = (path: string) => readFileSync(join(REPO, 'examples/trpc-prisma/src', path), 'utf8');
  const client = kit('client/trpc.ts');
  const app = kit('client/app.ts');
  const middlewares = source('auth-trpc/src/middlewares.ts');

  it('draws a mutation as it runs: splitLink to httpLink, whose headers() reads the token', () => {
    const steps = [...drawing.matchAll(/\{ code: '([^']+)', note:/gu)].map((m) => m[1] ?? '');

    expect(steps).toEqual(['splitLink', 'readCsrfToken()', '/trpc', 'sessionLink', 'describeError']);
    expect(client).toContain("const url = '/trpc';");
    expect(client).toContain('const headers = () => ({ [CSRF_HEADER]: readCsrfToken() });');
    // headers() runs inside the link splitLink picks for a mutation.
    expect(client).toContain("condition: (op) => op.type === 'mutation',");
    expect(client).toContain('true: httpLink({ url, headers }),');
    // sessionLink comes first in the chain, so it sees every answer on the way back.
    expect(ascending(positions(client, ['links: [', 'sessionLink,', 'splitLink({']))).toBe(true);
    expect(client).toContain("authCode(error) === 'session_expired'");
    expect(kit('client/errors.ts')).toContain('export function describeError(error: unknown)');
  });

  it('refuses where the adapter does: forbidden when the CSRF check fails', () => {
    expect(middlewares).toContain("throw toTRPCError(fail('forbidden', 'csrf'));");
    expect(drawing).toContain("const REFUSAL = 'forbidden';");
  });

  it('names the three ways app.ts learns the session ended, and where they land', () => {
    for (const code of ['onSessionEnded', 'onOtherTab']) {
      expect(drawing).toContain(`code: '${code}'`);
      expect(app).toContain(`${code}((`);
    }

    expect(drawing).toContain("code: 'visibilitychange'");
    expect(drawing).toContain('const CHECK_NOTE = `when visible, every');
    expect(app).toContain("document.addEventListener('visibilitychange', check);");
    expect(app).toContain('setInterval(check, SESSION_CHECK_MS);');
    expect(app).toMatch(/const ended = \(\): void => \{\n\s+forgetUser\(\);/u);
    expect(app).toContain('go(ROUTES.signIn, ENDED);');
    expect(drawing).toContain("const END_CODE = 'go(ROUTES.signIn)';");
  });

  it("lists the production headers exactly as the kit's server sends them", () => {
    const block = /```http\n([\s\S]*?)\n```/u.exec(guide('trpc-spa'))?.[1] ?? '';
    const listed = Object.fromEntries(
      block.split('\n').map((line) => {
        const at = line.indexOf(': ');

        return [line.slice(0, at).toLowerCase(), line.slice(at + 2)];
      }),
    );

    expect(listed).toEqual(
      securityHeaders({ dev: false, origin: 'https://app.example', https: true }),
    );
  });
});
