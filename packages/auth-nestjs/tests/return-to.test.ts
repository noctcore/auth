// `@ReturnTo()`: the request's return location, checked by the core, in a
// real Nest app on Express, and the reader on its own under a Fastify-shaped
// request.
import 'reflect-metadata';
import { Controller, Get } from '@nestjs/common';
import { AuthConfigError, returnToCheck } from '@noctcore/auth';
import { afterEach, describe, expect, it } from 'vitest';
import { Public, ReturnTo } from '../src';
import { readReturnTo } from '../src/return-to';
import { boot, Browser, type Booted } from './support';

const OPTIONS = { origin: 'https://app.example', fallback: '/account' };

@Public()
@Controller('back')
class BackController {
  @Get()
  back(@ReturnTo(OPTIONS) to: string) {
    return { to };
  }

  @Get('next')
  next(@ReturnTo({ ...OPTIONS, param: 'next', allow: ['https://docs.example'] }) to: string) {
    return { to };
  }
}

let t: Booted | undefined;

afterEach(async () => {
  await t?.app.close();
  t = undefined;
});

async function returnTo(path: string): Promise<unknown> {
  t ??= await boot({ controllers: [BackController] });

  const answer = await new Browser(t.app).send('GET', path);

  expect(answer.status).toBe(200);

  return answer.body['to'];
}

describe('@ReturnTo in a Nest app', () => {
  it('passes a path on the origin, with its query and fragment', async () => {
    expect(await returnTo(`/back?returnTo=${encodeURIComponent('/settings?tab=2#keys')}`)).toBe(
      '/settings?tab=2#keys',
    );
  });

  it('gives the fallback for another host, a protocol-relative value or javascript:', async () => {
    for (const value of [
      'https://evil.example/',
      '//evil.example',
      '/\\evil.example',
      'javascript:alert(1)',
    ])
      expect(await returnTo(`/back?returnTo=${encodeURIComponent(value)}`), value).toBe('/account');
  });

  it('gives the fallback when the parameter is missing or repeated', async () => {
    expect(await returnTo('/back')).toBe('/account');
    expect(await returnTo('/back?returnTo=%2Fa&returnTo=%2F%2Fevil.example')).toBe('/account');
  });

  it('reads the parameter it is given, and an allowed origin', async () => {
    expect(await returnTo(`/back/next?next=${encodeURIComponent('https://docs.example/x')}`)).toBe(
      'https://docs.example/x',
    );

    expect(await returnTo(`/back/next?returnTo=%2Fsettings`)).toBe('/account');
  });

  it('never reads the origin from the Host header', async () => {
    t ??= await boot({ controllers: [BackController] });

    const answer = await new Browser(t.app).send(
      'GET',
      `/back?returnTo=${encodeURIComponent('https://evil.example/x')}`,
      undefined,
      { host: 'evil.example', 'x-forwarded-host': 'evil.example' },
    );

    expect(answer.body['to']).toBe('/account');
  });
});

describe('ReturnTo options', () => {
  it('refuses a bad origin or fallback when the decorator is applied', () => {
    expect(() => ReturnTo({ origin: 'app.example', fallback: '/' })).toThrow(AuthConfigError);

    expect(() => ReturnTo({ origin: 'https://app.example', fallback: '//evil.example' })).toThrow(
      AuthConfigError,
    );
  });
});

describe('readReturnTo', () => {
  const check = returnToCheck(OPTIONS);

  it('reads the raw request under Fastify, and the url when there is no originalUrl', () => {
    expect(readReturnTo({ raw: { headers: {}, url: '/x?returnTo=%2Fa' } }, 'returnTo', check)).toBe(
      '/a',
    );

    expect(readReturnTo({ headers: {}, url: '/x?returnTo=%2Fb' }, 'returnTo', check)).toBe('/b');
  });

  it('gives the fallback for a request with no URL', () => {
    expect(readReturnTo({ headers: {} }, 'returnTo', check)).toBe('/account');
  });

  it('reads an absolute-form request target, and falls back when it does not parse', () => {
    expect(
      readReturnTo({ headers: {}, url: 'http://app.example/x?returnTo=%2Fc' }, 'returnTo', check),
    ).toBe('/c');

    for (const url of ['http://1.2.3.4.5/x?returnTo=%2Fa', 'http://[::1/?returnTo=%2Fa'])
      expect(readReturnTo({ headers: {}, url }, 'returnTo', check), url).toBe('/account');
  });
});
