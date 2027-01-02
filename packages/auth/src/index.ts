/**
 * @noctcore/auth: the framework-free core.
 *
 * Primitives in this entry point: randomness, hashing, email normalisation,
 * password policy, the hasher contract and the breached-password check,
 * cookies, CSRF, captcha, client IP resolution, durations, results and errors,
 * and the catalogue of result codes and mail events with their default
 * messages (also on `@noctcore/auth/messages`, sized for a browser).
 * Argon2id lives in `@noctcore/auth/argon2` so its native dependency stays
 * optional.
 */
export { systemClock, type Clock } from './ports/clock';
export { toMilliseconds, toSeconds, type Duration } from './shared/duration';
export { noopMetrics, silentLogger, type Logger, type Metrics } from './ports/logger';
export type { RequestMeta } from './shared/meta';
export {
  cryptoRandom,
  generateNumericCode,
  generateToken,
  isTokenShape,
  randomBytes,
  TOKEN_BYTES,
  type RandomSource,
} from './crypto/random';
export { hexDigestsEqual, hmacSha256Hex, secretsEqual, sha256Hex } from './crypto/hash';
export {
  normalizeEmail,
  type EmailNormalizer,
  type EmailPolicy,
  type NormalizedEmail,
} from './shared/email';
export type {
  EmailDomainDecider,
  EmailDomainDecision,
  EmailDomainPolicy,
  EmailDomainRules,
} from './shared/email-domains';
export {
  AccountStepError,
  AuthConfigError,
  fail,
  ok,
  toPublicError,
  type AccountStep,
  type AuthErrorCode,
  type AuthFailure,
  type AuthResult,
  type AuthSuccess,
} from './shared/errors';
export {
  DEFAULT_RESULT_MESSAGES,
  DEVICE_POLL_ERRORS,
  INTERNAL_CODE,
  messageFor,
  RESULT_CODES,
  type DevicePollError,
  type DevicePollErrorEntry,
  type MessageForOptions,
  type ResultCodeEntry,
  type ResultMessages,
} from './shared/result-codes';
export {
  MAIL_EVENTS,
  type MailEventEntry,
  type MailEventField,
  type MailEventType,
  type MailTemplates,
} from './ports/mail-templates';
export {
  checkPasswordPolicy,
  DEFAULT_PASSWORD_POLICY,
  normalizePassword,
  type PasswordPolicy,
  type PasswordPolicyVerdict,
} from './password/policy';
export {
  dummyHashFor,
  type PasswordHasher,
  type RecognisingHasher,
  type VerifyAdmission,
} from './password/hasher';
export {
  pwnedPasswords,
  type BreachChecker,
  type BreachCheckOptions,
  type BreachOutcome,
  type BreachVerdict,
  type PwnedPasswordsCacheOptions,
  type PwnedPasswordsChecker,
  type PwnedPasswordsOptions,
} from './password/breach';
export {
  createBlankSessionCookie,
  createSessionCookie,
  parseCookieHeader,
  resolveSameSite,
  serializeCookie,
  sessionCookieName,
  type CookieAttributes,
  type CookieSpec,
  type SameSite,
  type SessionCookieConfig,
} from './http/cookie';
export {
  assertExactOrigins,
  createCsrfToken,
  isSafeMethod,
  verifyCsrfToken,
  verifyFetchSite,
  verifyRequestOrigin,
} from './http/csrf';
export {
  appendSetCookie,
  bindCsrfToSession,
  csrfOriginAllowed,
  csrfRequestAllowed,
  handOutCsrfToken,
  readCsrfCookies,
  resolveCsrfSettings,
  startCsrfPreSession,
  type CsrfContext,
  type CsrfCookies,
  type CsrfHandout,
  type CsrfOriginPolicy,
  type CsrfSessionRef,
  type CsrfSettings,
  type CsrfSettingsInput,
  type SetCookieTarget,
} from './http/csrf-adapter';
export { returnToCheck, safeReturnTo, type ReturnToOptions } from './http/return-to';
export {
  enforceNoStore,
  isCacheHeader,
  markNoStore,
  NO_STORE,
  type NoStoreTarget,
} from './http/no-store';
export type { CaptchaDoor, CaptchaVerdict, CaptchaVerifier } from './ports/captcha';
export type { OutcomeHook, UnavailableOutcome, UnavailableReason } from './ports/provider-outcome';
export {
  turnstile,
  type TurnstileOptions,
  type TurnstileOutcome,
  type TurnstileOutcomeBase,
  type TurnstileRefusalReason,
  type TurnstileVerifier,
} from './http/turnstile';
export {
  clientIp,
  maskIp,
  parseTrustProxy,
  resolveClientIpHeader,
  resolveTrustedHops,
  type TrustedHops,
} from './http/ip';
export { canonicalIp } from './shared/ip-canonical';
export { DEFAULT_IPV6_PREFIX, rateLimitIpKey } from './throttle/ip-key';
export {
  isTrustedAddress,
  resolveTrustedProxies,
  TRUST_PROXY_PRESETS,
  type TrustProxyPreset,
} from './http/ip-ranges';
export type {
  AccountState,
  AddPendingActionResult,
  AuthUser,
  CounterStore,
  CounterWindow,
  DeleteUserOptions,
  DeleteUserResult,
  DisableAccountResult,
  DisabledAccount,
  DisabledFrom,
  DisabledTransitionResult,
  EmailChangeResult,
  EnableAccountResult,
  RemovePendingActionResult,
  SessionCreateOptions,
  SessionCreateResult,
  SessionStore,
  StoredSession,
  StoredToken,
  TokenStore,
  UserStore,
  WithPasswordHash,
} from './ports/stores';
export { NO_SUCH_USER_ID } from './ports/stores';
export { createDeviceToken, verifyDeviceToken } from './throttle/device-token';
export { DEVICE_CLOCK_SKEW_MS } from './shared/clock-skew';
export type { AuthMailEvent, Mailer, MailRequestMeta, VerifyEmailMail } from './ports/mail';
export type {
  AuditPage,
  AuditQuery,
  AuditRecord,
  AuditSink,
  AuthEvent,
  AuthEventType,
} from './ports/audit';
export {
  ACCOUNT_EXPORT_FORMAT,
  ACCOUNT_EXPORT_VERSION,
  type AccountExport,
  type AccountExportSections,
  type ExportedApiKey,
  type ExportedAudit,
  type ExportedAuditEvent,
  type ExportedInvitations,
  type ExportedLock,
  type ExportedMembership,
  type ExportedProfile,
  type ExportedProviderAccount,
  type ExportedProviderTokenState,
  type ExportedReceivedInvitation,
  type ExportedSentInvitation,
  type ExportedSession,
  type ExportedTrustedDevice,
  type ExportedTwoFactor,
} from './ports/account-export';
export {
  ACCOUNT_EXPORT_AUDIT_LIMIT,
  type ExportDataInput,
  type ExportDataResult,
  type ExportOwnDataInput,
} from './flows/account-export';
export type {
  SecretCipher,
  SecretCipherContext,
  StoredStepUp,
  StoredTotpFactor,
  StoredTrustedDevice,
  TwoFactorStore,
} from './ports/two-factor';
export type { MembershipStore, MemberWrite, StoredMember } from './ports/membership';
export type { ApiKeyStore, StoredApiKey } from './ports/api-keys';
export type { InvitationStore, StoredInvitation } from './ports/invitations';
export type {
  ProviderAccountStore,
  ReplaceTokensInput,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from './ports/provider-accounts';
export { SessionManager } from './session/session-manager';
export { clearsSessionCookie } from './flows/session-validation';
export {
  adoptLegacySessions,
  type LegacySession,
  type LegacySessionOptions,
} from './session/legacy-sessions';
export type {
  AttributeSchema,
  EndedSession,
  MintInput,
  MintResult,
  SessionOptions,
  SessionRefusal,
  ValidateResult,
} from './session/session-types';
export { OneTimeTokens, type TokenRedemption } from './tokens/one-time-tokens';
export { Throttle } from './throttle/throttle';
export { accountKey } from './throttle/counter-keys';
export type {
  DoorMode,
  DoorRule,
  FactorGate,
  Hit,
  LockoutOptions,
  LockState,
  LoginGate,
  NewLock,
  PermanentLockOptions,
  RateLimitRule,
  WindowHit,
} from './throttle/rules';
export type {
  AccountDeletionJob,
  AuthConfig,
  AuthPlugin,
  Door,
  PasswordResetJob,
} from './core/config';
export { DEFAULT_DOOR_LIMITS } from './core/config';
export { BACKGROUND_METRIC, type BackgroundOptions } from './core/background';
export { createAuth, type Auth } from './create-auth';
export {
  assertProductionReady,
  checkProduction,
  productionCheckOnBoot,
  type ProductionAssertOptions,
  type ProductionCheckLogger,
  type ProductionCheckOptions,
  type ProductionCheckSetting,
  type ProductionCsrfInput,
  type ProductionSource,
} from './core/production-check';
export {
  PRODUCTION_CHECKS,
  productionCheckDocs,
  type ProductionCheckEntry,
  type ProductionCheckId,
  type ProductionFinding,
  type ProductionSeverity,
} from './core/production-checks';
export {
  markNotForProduction,
  NOT_FOR_PRODUCTION,
  notForProductionReason,
  type NotForProduction,
} from './ports/production';
export { definePlugin, type PluginFlows } from './core/plugins';
export {
  refuse,
  type AuthHooks,
  type HookInput,
  type HookResult,
  type IssueVia,
  type PasswordResetRequirements,
  type Refusal,
  type RevocationReason,
  type ScopeDecision,
  type ScopeDecisions,
  type SecuringReason,
  type SessionStanding,
  type TwoFactorStanding,
  type ValidatedSession,
} from './core/hooks';
export type {
  IssuedSession,
  IssueOptions,
  PluginContext,
  StoreAndMailOutcome,
} from './core/plugin-context';
export type { LoginInput, LoginOutcome } from './flows/login';
export type { LockTarget } from './flows/lockout-admin';
export type {
  AccountStatus,
  DisableAccountInput,
  DisableResult,
  EnableAccountInput,
  EnableResult,
} from './flows/accounts';
export {
  BUILT_IN_ACTIONS,
  isActionName,
  type BuiltInAction,
  type ClearActionInput,
  type ClearActionResult,
  type RequireActionInput,
  type RequireActionResult,
} from './flows/pending-actions';
export type {
  DeleteAccountInput,
  DeleteAccountResult,
  DeletionRequested,
  EraseResult,
  ProcessDeletionResult,
  RequestDeletionInput,
} from './flows/account-deletion';
export type { RegisterInput, RegisterOutcome } from './flows/register';
export type { PasswordResetInspection } from './flows/password-reset';
export type { VerifiedEmail } from './flows/email-verification';
export type {
  ChangedEmail,
  EmailChangeRequested,
  RequestEmailChangeInput,
} from './flows/email-change';
export type { RevokeSessionOutcome, SessionSummary } from './flows/session-management';
export type {
  AdminSessionRevokeInput,
  AdminSessionsListInput,
  AdminSessionsRevokeAllInput,
} from './flows/admin-sessions';
export type {
  AdminPasswordResetInput,
  AdminPasswordResetOutcome,
} from './flows/password-reset-request';
