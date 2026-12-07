/**
 * Every request the OAuth plugin and its providers send (OIDC discovery, the
 * key set, the token endpoint, a provider's user API) goes through here:
 *
 * - HTTPS only, and redirects are refused, so a document cannot send the
 *   server to a plain-HTTP or internal address;
 * - the app's timeout (default 5 s), so a slow provider cannot hold a
 *   request open;
 * - a cap on the response body (default 64 KiB), counted as it streams, so a
 *   provider cannot make the server buffer an unbounded body;
 * - only a 200 with a JSON object counts (a JSON array for `getJsonList`,
 *   such as GitHub's list of addresses); anything else throws an
 *   `OAuthError` whose reason names the status, never the body.
 */
import { OAuthError } from './errors';

export interface OAuthHttp {
  /** GET, expecting a JSON object. */
  getJson(
    url: string,
    headers?: Readonly<Record<string, string>>,
  ): Promise<Record<string, unknown>>;
  /** GET, expecting a JSON array (a provider API that answers with a list). */
  getJsonList(url: string, headers?: Readonly<Record<string, string>>): Promise<unknown[]>;
  /** POST of a form, expecting a JSON object. */
  postForm(
    url: string,
    form: URLSearchParams,
    headers?: Readonly<Record<string, string>>,
  ): Promise<Record<string, unknown>>;
}

export interface HttpSettings {
  readonly fetch: typeof fetch;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
}

/** Reads the body, refusing it once it passes `max` bytes. */
async function readCapped(response: Response, max: number): Promise<string> {
  // Stryker disable next-line StringLiteral: Number('') is 0, the same as Number('0')
  const declared = Number(response.headers.get('content-length') ?? '0');

  if (declared > max) {
    await response.body?.cancel();

    throw new OAuthError('response_too_large');
  }

  const chunks: Uint8Array[] = [];
  let size = 0;

  if (response.body) {
    for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
      size += chunk.byteLength;

      if (size > max) throw new OAuthError('response_too_large');

      chunks.push(chunk);
    }
  }

  const bytes = new Uint8Array(size);
  let offset = 0;

  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder().decode(bytes);
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new OAuthError('invalid_json');
  }
}

function asObject(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw new OAuthError('invalid_json');

  return value as Record<string, unknown>;
}

function asList(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw new OAuthError('invalid_json');

  return value;
}

/** Whether `url` is an absolute https URL. */
export function isHttpsUrl(url: unknown): url is string {
  if (typeof url !== 'string' || !URL.canParse(url)) return false;

  return new URL(url).protocol === 'https:';
}

export function createHttp(settings: HttpSettings): OAuthHttp {
  const send = async (url: string, init: RequestInit): Promise<unknown> => {
    if (!isHttpsUrl(url)) throw new OAuthError('not_https');

    let response: Response;

    try {
      response = await settings.fetch(url, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(settings.timeoutMs),
      });
    } catch {
      throw new OAuthError('unreachable');
    }

    if (response.status !== 200) {
      await response.body?.cancel();

      throw new OAuthError(`status_${response.status}`);
    }

    return parseJson(await readCapped(response, settings.maxResponseBytes));
  };

  const get = (url: string, headers: Readonly<Record<string, string>>) =>
    send(url, { method: 'GET', headers: { accept: 'application/json', ...headers } });

  return {
    getJson: async (url, headers = {}) => asObject(await get(url, headers)),
    getJsonList: async (url, headers = {}) => asList(await get(url, headers)),
    postForm: async (url, form, headers = {}) =>
      asObject(
        await send(url, {
          method: 'POST',
          body: form.toString(),
          headers: {
            accept: 'application/json',
            'content-type': 'application/x-www-form-urlencoded',
            ...headers,
          },
        }),
      ),
  };
}
