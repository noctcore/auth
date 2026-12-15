/**
 * @noctcore/auth/messages: the catalogue of client-visible result codes with
 * their default English messages, `messageFor`, and the mail events with
 * their fields and default templates.
 *
 * Browser-sized, with no server modules and no Node imports, so a client can
 * translate the codes it receives. The same exports are on the main entry.
 *
 * Guide: Build, "Translating results and mails".
 */
export {
  DEFAULT_RESULT_MESSAGES,
  DEVICE_POLL_ERRORS,
  INTERNAL_CODE,
  messageFor,
  RESULT_CODES,
  type AuthErrorCode,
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
