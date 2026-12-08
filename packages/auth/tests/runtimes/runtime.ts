/**
 * Which JavaScript runtime the suite is running on. The suite runs on Node,
 * Bun, Deno and Cloudflare workerd (see `docs: runtime support`); a handful of
 * tests read the source tree from disk, start a local HTTP server or load a
 * native module, and skip themselves where the runtime has none of those.
 */
export type Runtime = 'node' | 'bun' | 'deno' | 'workerd';

export function detectRuntime(): Runtime {
  const host = globalThis as { Deno?: unknown; Bun?: unknown; navigator?: { userAgent?: string } };

  if (host.navigator?.userAgent === 'Cloudflare-Workers') return 'workerd';
  if (host.Bun !== undefined) return 'bun';
  if (host.Deno !== undefined) return 'deno';

  return 'node';
}

/** Whether the tests can read the repository from disk and listen on a local port. */
export const hasLocalFilesAndSockets = detectRuntime() !== 'workerd';
