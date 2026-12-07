/**
 * How the device-code plugin reaches the grant flows of the API keys plugin
 * it is given, without a flow of either being public for the other: the
 * plugin object carries them under a registered symbol. A registered symbol
 * (`Symbol.for`), not a module variable, because the CommonJS build bundles
 * each entry point on its own, so the two plugins may each hold their own
 * copy of this module.
 */
import type { CreatedApiKey, CreateApiKeyInput, CreationGrant } from './create';
import type { Context } from './runtime';
import type { AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

export const GRANT_FLOWS: unique symbol = Symbol.for(
  '@noctcore/auth/api-keys:grant-flows',
) as never;

/** The grant flows of one API keys plugin, once `createAuth` started it. */
export interface GrantFlows {
  /** The context the plugin was started with, to check both plugins share one `createAuth`. */
  readonly context: Context;
  /** `authorizeCreation` for a grant token only the caller can derive: the answer's `grant` is the key id. */
  authorizeCreation(
    input: CreateApiKeyInput<unknown>,
    tokenHash: string,
  ): Promise<AuthResult<CreationGrant>>;
  /** Voids a grant issued to `tokenHash` for `keyId`, so it can never be redeemed. */
  voidGrant(keyId: string, tokenHash: string): Promise<void>;
  createFromGrant(input: {
    readonly grant: string;
    readonly meta: RequestMeta;
  }): Promise<AuthResult<CreatedApiKey>>;
}

/** Null before `createAuth` started the plugin, or for an object that is no API keys plugin. */
export function grantFlowsOf(plugin: unknown): GrantFlows | null {
  if (typeof plugin !== 'object' || plugin === null) return null;

  const read = (plugin as { readonly [GRANT_FLOWS]?: unknown })[GRANT_FLOWS];

  return typeof read === 'function' ? ((read as () => GrantFlows | null)() ?? null) : null;
}
