// Boots the real AppModule with test settings, a recording mailer and (for
// the OAuth tests) a fetch that reaches a fixture GitHub, and a browser-like
// client that keeps cookies and sends what a same-origin page sends.
import 'reflect-metadata';
import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { recordingMailer } from '@noctcore/auth/testing';
import { csrfGate } from '@noctcore/auth-nestjs';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { readConfig } from '../src/config';
import { MAILER, OAUTH_FETCH } from '../src/infra.module';

// Localhost: the OAuth plugin takes a plain-http callback URL only there.
export const ORIGIN = 'http://localhost:3000';

export async function bootApp(
  vars: Record<string, string | undefined> = {},
  oauthFetch: typeof fetch = () => Promise.reject(new Error('no provider in this test')),
) {
  const config = {
    ...readConfig({
      AUTH_SECRET: 'example-auth-secret-at-least-32-bytes!',
      CSRF_SECRET: 'example-csrf-secret-at-least-32-bytes!',
      APP_ORIGIN: ORIGIN,
      TRUST_PROXY: '1',
      ...vars,
    }),
    // The suite loads @noctcore/auth/testing (the recording mailer).
    allowTestHelpers: true,
  };

  const mailer = recordingMailer();

  const moduleRef = await Test.createTestingModule({ imports: [AppModule.withConfig(config)] })
    .overrideProvider(MAILER)
    .useValue(mailer)
    .overrideProvider(OAUTH_FETCH)
    .useValue(oauthFetch)
    .compile();

  const app = moduleRef.createNestApplication({ logger: false });

  // As in src/main.ts.
  app.use(csrfGate(app));
  await app.init();

  return { app, mailer, config };
}

export interface Answer {
  status: number;
  location: string | undefined;
  body: Record<string, unknown>;
}

export class Browser {
  readonly cookies = new Map<string, string>();

  constructor(
    private readonly app: INestApplication,
    private readonly ip = '203.0.113.10',
  ) {}

  async send(method: 'GET' | 'POST', path: string, body?: object): Promise<Answer> {
    const server = request(this.app.getHttpServer() as Parameters<typeof request>[0]);
    const pending = method === 'GET' ? server.get(path) : server.post(path);

    void pending
      .redirects(0)
      .set('origin', ORIGIN)
      .set('sec-fetch-site', 'same-origin')
      .set('x-csrf-token', this.cookies.get('csrf') ?? '')
      .set('x-forwarded-for', this.ip)
      .set('cookie', [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '));

    const response = body === undefined ? await pending : await pending.send(body);
    const raw = response.headers['set-cookie'] as string[] | string | undefined;

    for (const line of raw === undefined ? [] : [raw].flat()) {
      const [pair = '', ...attributes] = line.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq);

      if (attributes.some((a) => a.trim().toLowerCase() === 'max-age=0')) this.cookies.delete(name);
      else this.cookies.set(name, decodeURIComponent(pair.slice(eq + 1)));
    }

    return {
      status: response.status,
      location: response.headers['location'] as string | undefined,
      body: response.body as Record<string, unknown>,
    };
  }
}
