import { markTestHelpersLoaded } from '../../shared/test-helpers';

/** Why every in-memory store is not for production, as the production check reports it. */
export const IN_MEMORY = 'in-memory: nothing survives a restart or is shared between processes';

/**
 * `IN_MEMORY`, for a store's marker, after recording that the testing entry
 * point is loaded: a store a bundler imported straight from its chunk,
 * without running the entry module, still leaves the record `createAuth`
 * reads (shared/test-helpers.ts).
 */
export function inMemory(): typeof IN_MEMORY {
  markTestHelpersLoaded();

  return IN_MEMORY;
}
