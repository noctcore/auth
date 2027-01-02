/**
 * The environment name the process runs under, read the one way that works
 * on every runtime the package supports: through `globalThis`, so a runtime
 * without a `process` (a browser, a worker without Node compatibility)
 * reads undefined instead of throwing a ReferenceError.
 */

/**
 * `process.env.NODE_ENV`, or undefined where there is no process or reading
 * the environment is refused (Deno without `--allow-env` throws): a boot
 * check must never be what crashes the boot.
 */
export function readNodeEnv(): string | undefined {
  try {
    const host = globalThis as { process?: { env?: Record<string, unknown> } };
    const env: unknown = host.process?.env?.['NODE_ENV'];

    return typeof env === 'string' ? env : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Whether `NODE_ENV` says production, in any letter case and with any
 * surrounding whitespace: a refusal that reads it must not be turned off by
 * `Production` or a trailing space in a deployment file.
 */
export function isProductionEnv(nodeEnv: string | undefined = readNodeEnv()): boolean {
  return nodeEnv?.trim().toLowerCase() === 'production';
}
