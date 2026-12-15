---
'@noctcore/auth': minor
---

Add `RESULT_CODES`, `messageFor` and `MAIL_EVENTS`: every client-visible result code and mail event with default English messages, also on `@noctcore/auth/messages`.

Docs: /build/translating/

`RESULT_CODES` lists each code a flow can return with what it means, the flows that return it, a default message for the end user and whether the message must stay generic (`enumerationSafe`). `AuthErrorCode` is now its keys, so a code without a catalogue entry does not compile. `messageFor(code, { locale, messages })` answers the app's message for the locale, then for its language, then the English default, and answers the `internal` message for any string that is not a code. Type an app's map with `satisfies ResultMessages` so a missing code fails the build; the map is keyed by code, never by audit reason, so the causes one code stands for share one message. `MAIL_EVENTS` lists every mail event type with its fields and a plain default subject and body to copy (the library still never renders or sends mail), typed for app templates by `MailTemplates`. `DEVICE_POLL_ERRORS` holds a default line for each device-code poll error. The docs gain a reference page rendered from the catalogue, a generated row per code on the troubleshooting page, and a Build guide on translating results and mails.
