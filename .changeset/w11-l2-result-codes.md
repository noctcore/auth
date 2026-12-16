---
'@noctcore/auth': minor
---

Add `RESULT_CODES`, `messageFor` and `MAIL_EVENTS`: every client-visible result code and mail event with default English messages, also on `@noctcore/auth/messages`.

Behaviour change: audit reasons that were spelled like a result code are renamed, so a reason passed to `messageFor` by mistake answers `internal`: `password_not_set` is `no_password`, `invalid_email` is `email_malformed`, `email_not_ascii` is `email_non_ascii`, `email_in_use` is `email_taken`, `email_unverified` is `email_not_verified`, `captcha_unavailable` is `captcha_unreachable`, `password_too_long` is `password_over_max_length`, `self_target` is `target_is_actor`, `last_admin` is `would_remove_last_admin`, `last_sign_in_method` is `only_sign_in_method`, and a session past its lifetime is `session_past_expiry` (was `session_expired`). A custom OAuth provider's `OAuthError` reason spelled like a code is recorded as `exchange_failed`. `apiKeys.revokeAllForUser` copies only `userId` and `meta` from its input, so a `reason` a JavaScript caller adds (the type never allowed one) no longer reaches the `api_key.revoked` audit row. Result codes do not change.

Action needed: update dashboards, alerts and queries that match the old reasons in audit rows or metrics.

Docs: /build/translating/

`RESULT_CODES` lists each code a flow can return with what it means, the flows that return it, a default message for the end user and whether the message must stay generic (`enumerationSafe`). `AuthErrorCode` is now its keys, so a code without a catalogue entry does not compile. `messageFor(code, { locale, messages })` answers the app's message for the locale, then for its language (in any case: `pt-br` finds `pt-BR`), then the English default, and answers the `internal` message for any string that is not a code. Type an app's map with `satisfies ResultMessages` so a missing code fails the build; the map is keyed by code, never by audit reason, so the causes one code stands for share one message. `MAIL_EVENTS` lists every mail event type with its fields and a plain default subject and body to copy (the library still never renders or sends mail), typed for app templates by `MailTemplates`. `DEVICE_POLL_ERRORS` holds a default line for each device-code poll error. The docs gain a reference page rendered from the catalogue, a generated row per code on the troubleshooting page, and a Build guide on translating results and mails.
