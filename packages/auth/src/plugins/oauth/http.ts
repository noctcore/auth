/**
 * Every request the OAuth plugin and its providers send (OIDC discovery, the
 * key set, the token endpoint, a provider's user API) goes through here:
 *
 * - HTTPS only, and redirects are refused, so a document cannot send the
 *   server to a plain-HTTP or internal address; the one exception is plain
 *   http to the exact loopback origin of a base URL the app configured on a
 *   built-in provider (a local stand-in, see base-url.ts);
 * - the app's timeout (default 5 s), so a slow provider cannot hold a
 *   request open;
 * - a cap on the response body (default 64 KiB), counted as it streams, so a
 *   provider cannot make the server buffer an unbounded body;
 * - only a 200 with a JSON object counts (a JSON array for `getJsonList`,
 *   such as GitHub's list of addresses); anything else throws an
 *   `OAuthError` whose reason names the status, never the body. A token
 *   request (`postForm`) refused with a 400 or 401 also carries the answer's
 *   RFC 6749 `error` code, only when it is one the RFC defines
 *   (`tokenError`).
 */
import { isAllowedUrlString } from './base-url';
import { OAuthError, tokenErrorOf } from './errors';

export interface OAuthHttp {
  /** GET, expecting a JSON object. */
  getJson(
    url: string,
    headers?: Readonly<Record<string, string>>,
  ): Promise<Record<string, unknown>>;
  /** GET, expecting a JSON array (a provider API that answers with a list). */
  getJsonList(url: string, headers?: Readonly<Record<string, string>>): Promise<unknown[]>;
  /**
   * POST of a form (a token request), expecting a JSON object. A 400 or 401
   * throws an `OAuthError` carrying the answer's RFC 6749 `error` code in
   * `tokenError`, when it is one the RFC defines.
   */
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
  /** Plain http origins this client may call: the loopback bases of one built-in provider. Default none. */
  readonly loopbackOrigins?: ReadonlySet<string>;
}

/** Reads the body, refusing it once it passes `max` bytes. */
async function readCapped(response: Response, max: number): Promise<string> {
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

export function createHttp(settings: HttpSettings): OAuthHttp {
  const loopbackOrigins = settings.loopbackOrigins ?? new Set<string>();

  /**
   * The error for an answer other than a 200. A token request's 400 or 401
   * is read (within the same cap) for its RFC 6749 `error` code; any other
   * body is dropped unread.
   */
  const refusal = async (response: Response, readsTokenError: boolean): Promise<OAuthError> => {
    const reason = `status_${response.status}`;

    if (!readsTokenError || (response.status !== 400 && response.status !== 401)) {
      await response.body?.cancel();

      return new OAuthError(reason);
    }

    try {
      return new OAuthError(
        reason,
        tokenErrorOf(JSON.parse(await readCapped(response, settings.maxResponseBytes))),
      );
    } catch {
      return new OAuthError(reason);
    }
  };

  const send = async (
    url: string,
    init: RequestInit,
    readsTokenError = false,
  ): Promise<unknown> => {
    if (!isAllowedUrlString(url, loopbackOrigins)) throw new OAuthError('not_https');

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

    if (response.status !== 200) throw await refusal(response, readsTokenError);

    return parseJson(await readCapped(response, settings.maxResponseBytes));
  };

  const get = (url: string, headers: Readonly<Record<string, string>>) =>
    send(url, { method: 'GET', headers: { accept: 'application/json', ...headers } });

  return {
    getJson: async (url, headers = {}) => asObject(await get(url, headers)),
    getJsonList: async (url, headers = {}) => asList(await get(url, headers)),
    postForm: async (url, form, headers = {}) =>
      asObject(
        await send(
          url,
          {
            method: 'POST',
            body: form.toString(),
            headers: {
              accept: 'application/json',
              'content-type': 'application/x-www-form-urlencoded',
              ...headers,
            },
          },
          true,
        ),
      ),
  };
}
