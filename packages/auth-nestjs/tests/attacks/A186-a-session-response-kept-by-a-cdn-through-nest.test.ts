// A186: one visitor's session response served to another by a CDN, through
// a Nest app.
//
// The app marks routes cacheable the Nest way: `@Header('Cache-Control',
// 'public, max-age=600')` on the handler, a global interceptor that sets
// `Cache-Control` after the handler returned, or an Express middleware that
// adds `CDN-Cache-Control`. A response that signs someone in, hands a first
// visit its pre-session and CSRF cookies, or answers for a session then sits
// in a CDN, `Set-Cookie` and all, for the next visitor.
//
// Stopped by: auth-nestjs src/request.ts (`appendCookie` is the core's
//   `appendSetCookie`, which runs `enforceNoStore`; `noStoreForSession`),
//   src/csrf-check.ts and src/session.guard.ts (a request that carries a
//   session token gets `noStoreForSession`, on an exempt path too),
//   src/session-cookies.ts (the token route and every cookie write); core
//   http/no-store.ts (`private, no-store` held until the headers go out:
//   `setHeader` ignores cache headers from then on and `writeHead` sets the
//   mark again, keeping a `no-transform` the app asked for, as `@Sse()`
//   does). Fastify is expected to work through its raw response the same
//   way; not tested.
// Learn: Trust proxy and client IPs, "Caches in front of the app"; Build, "Use with NestJS"
import {
  Controller,
  Get,
  Header,
  Inject,
  Injectable,
  Post,
  Req,
  Res,
  Sse,
  type CallHandler,
  type ExecutionContext,
  type NestInterceptor,
} from '@nestjs/common';
import { NO_STORE, type AuthUser } from '@noctcore/auth';
import { map, of, type Observable } from 'rxjs';
import { afterEach, describe, expect, it } from 'vitest';
import { CurrentUser, Public, SessionCookies } from '../../src';
import { AccountController, boot, Browser, EMAIL, PASSWORD, type Booted } from '../support';

const PUBLIC = 'public, max-age=600';

/** Sets the app's cache rule after the handler returned, as a caching interceptor would. */
@Injectable()
class PublicCacheInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const res = context.switchToHttp().getResponse<{ setHeader(n: string, v: string): void }>();

    return next.handle().pipe(
      map((body: unknown) => {
        res.setHeader('Cache-Control', PUBLIC);
        res.setHeader('Surrogate-Control', 'max-age=600');

        return body;
      }),
    );
  }
}

@Public()
@Controller('cached')
class CachedController {
  constructor(@Inject(SessionCookies) private readonly cookies: SessionCookies) {}

  @Get()
  @Header('Cache-Control', PUBLIC)
  page(@CurrentUser() user: AuthUser | null) {
    return { user: user?.id ?? null };
  }

  @Get('token')
  @Header('Cache-Control', PUBLIC)
  token(@Req() req: unknown, @Res({ passthrough: true }) res: unknown) {
    return this.cookies.csrfToken(req, res);
  }

  /** An event stream: Nest sends its own `Cache-Control`, with `no-transform`. */
  @Sse('events')
  events(): Observable<{ data: string }> {
    return of({ data: 'one' });
  }

  @Post('signout')
  @Header('Cache-Control', PUBLIC)
  signOut(@Req() req: unknown, @Res({ passthrough: true }) res: unknown) {
    return this.cookies.signOut(req, res);
  }
}

/** On the exempt path, so only the guard sees the request. */
@Public()
@Controller('open')
class ExemptController {
  @Get('webhook')
  @Header('Cache-Control', PUBLIC)
  hook(@CurrentUser() user: AuthUser | null) {
    return { user: user?.id ?? null };
  }
}

let t: Booted;

afterEach(async () => {
  await t.app.close();
});

async function bootCached() {
  return boot({
    controllers: [AccountController, CachedController, ExemptController],
    beforeInit: (app) => {
      app.useGlobalInterceptors(new PublicCacheInterceptor());

      // An Express middleware ahead of the module that adds a CDN rule to everything.
      app.use((_req: unknown, res: { setHeader(n: string, v: string): void }, next: () => void) => {
        res.setHeader('CDN-Cache-Control', PUBLIC);
        next();
      });
    },
  });
}

async function signedIn(): Promise<Browser> {
  const browser = new Browser(t.app);

  await browser.send('GET', '/cached');
  const login = await browser.send('POST', '/api/login', { email: EMAIL, password: PASSWORD });

  expect(login.status).toBe(201);
  expect(login.headers['cache-control']).toBe(NO_STORE);

  return browser;
}

const cdnRules = (headers: Readonly<Record<string, unknown>>) =>
  Object.keys(headers).filter((name) =>
    ['cdn-cache-control', 'surrogate-control'].includes(name.toLowerCase()),
  );

describe('A186: a session response kept by a CDN through Nest', () => {
  it("keeps a first visit's handout private over @Header, an interceptor and a middleware", async () => {
    t = await bootCached();

    const first = await new Browser(t.app).send('GET', '/cached');

    expect(first.setCookies.length).toBeGreaterThan(0);
    expect(first.headers['cache-control']).toBe(NO_STORE);
    expect(cdnRules(first.headers)).toEqual([]);
  });

  it('keeps a response answered for a session private, with no cookie written', async () => {
    t = await bootCached();
    const browser = await signedIn();

    const page = await browser.send('GET', '/cached');

    expect(page.body).toEqual({ user: t.userId });
    expect(page.setCookies).toEqual([]);
    expect(page.headers['cache-control']).toBe(NO_STORE);
    expect(cdnRules(page.headers)).toEqual([]);

    // On the exempt path the middleware never runs; the guard still read the session.
    const exempt = await browser.send('GET', '/open/webhook');

    expect(exempt.body).toEqual({ user: t.userId });
    expect(exempt.headers['cache-control']).toBe(NO_STORE);
  });

  it('keeps a signed-in event stream private and keeps the no-transform it asked for', async () => {
    t = await bootCached();
    const browser = await signedIn();

    const stream = await browser.send('GET', '/cached/events');

    expect(stream.status).toBe(200);
    expect(stream.headers['content-type']).toContain('text/event-stream');
    expect(stream.headers['cache-control']).toBe(`${NO_STORE}, no-transform`);
    expect(cdnRules(stream.headers)).toEqual([]);
  });

  it('keeps a signed-in request the guard never sees private, through the CSRF middleware', async () => {
    t = await bootCached();
    const browser = await signedIn();

    // No route matches, so no guard runs: only the middleware read the session.
    const missing = await browser.send('GET', '/nowhere');

    expect(missing.status).toBe(404);
    expect(missing.setCookies).toEqual([]);
    expect(missing.headers['cache-control']).toBe(NO_STORE);
    expect(cdnRules(missing.headers)).toEqual([]);
  });

  it('keeps the token route and a sign-out private over the route rule', async () => {
    t = await bootCached();

    // No session and its cookies already held: only the token makes it private.
    const anonymous = new Browser(t.app);

    await anonymous.send('GET', '/cached');
    const token = await anonymous.send('GET', '/cached/token');

    expect(token.setCookies).toEqual([]);
    expect(token.headers['cache-control']).toBe(NO_STORE);

    const browser = await signedIn();

    const out = await browser.send('POST', '/cached/signout');

    expect(out.setCookies.length).toBeGreaterThan(0);
    expect(out.headers['cache-control']).toBe(NO_STORE);
    expect(cdnRules(out.headers)).toEqual([]);
  });

  it('leaves the app its cache rule on a response with no session and no cookie', async () => {
    t = await bootCached();
    const browser = new Browser(t.app);

    await browser.send('GET', '/cached');
    const second = await browser.send('GET', '/cached');

    expect(second.setCookies).toEqual([]);
    expect(second.headers['cache-control']).toBe(PUBLIC);
  });
});
