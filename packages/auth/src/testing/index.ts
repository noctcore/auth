/**
 * The test kit: the conformance suite every store adapter must pass,
 * in-memory stores that pass it, and fakes for unit tests. Published with the
 * helpers of src/app-testing as `@noctcore/auth/testing` (src/testing-entry.ts).
 * Never for production: loading it is recorded, and `createAuth` then refuses
 * to start without `allowTestHelpers: true`, and refuses under `NODE_ENV`
 * production (shared/test-helpers.ts).
 */
import { markTestHelpersLoaded } from '../shared/test-helpers';

markTestHelpersLoaded();

export { apiKeyStoreConformance } from './conformance/api-key-store';
export { auditSinkConformance } from './conformance/audit-sink';
export { counterStoreConformance } from './conformance/counter-store';
export { deviceCodeStoreConformance } from './conformance/device-code-store';
export { invitationStoreConformance } from './conformance/invitation-store';
export { membershipStoreConformance } from './conformance/membership-store';
export { providerAccountStoreConformance } from './conformance/provider-account-store';
export {
  sessionStoreConformance,
  type SessionStoreConformanceOptions,
} from './conformance/session-store';
export { tokenStoreConformance } from './conformance/token-store';
export { twoFactorStoreConformance } from './conformance/two-factor-store';
export { userStoreConformance, type UserStoreConformanceOptions } from './conformance/user-store';
export {
  runConformance,
  sleep,
  uniqueId,
  type ConformanceCase,
  type ConformanceContext,
  type TestApi,
} from './harness';
export { MemoryApiKeyStore } from './memory/api-key-store';
export { MemoryCounterStore } from './memory/counter-store';
export { MemoryInvitationStore } from './memory/invitation-store';
export { MemoryMembershipStore } from './memory/membership-store';
export { memoryStores, type MemoryStores } from './memory/memory-stores';
export { MemoryProviderAccountStore } from './memory/provider-account-store';
export { MemorySessionStore } from './memory/session-store';
export { MemoryTokenStore } from './memory/token-store';
export { MemoryTwoFactorStore } from './memory/two-factor-store';
export { MemoryUserStore } from './memory/user-store';
export {
  manualClock,
  plainHasher,
  recordingAudit,
  recordingMailer,
  type ManualClock,
  type RecordingAudit,
  type RecordingMailer,
} from './fakes';
