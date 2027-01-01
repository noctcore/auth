import { toPublicError, type AuthFailure } from '@noctcore/auth';
// The browser-sized entry: a client bundle can import it too.
import { messageFor, type ResultMessages } from '@noctcore/auth/messages';

// One complete map per language. `satisfies` fails the build when a code has
// no message, so a code added in a new release cannot reach a user untranslated.
// The keys are codes: the causes one code stands for share its message.
const pl = {
  invalid_credentials: 'Nieprawidłowy adres e-mail lub hasło.',
  invalid_token: 'Ten kod lub link jest nieprawidłowy albo wygasł. Poproś o nowy.',
  invalid_email: 'Podaj prawidłowy adres e-mail.',
  email_not_ascii: 'Użyj adresu e-mail złożonego ze zwykłych liter, cyfr i symboli.',
  email_domain_not_allowed: 'Adresów w tej domenie nie można tu użyć.',
  weak_password: 'To hasło jest za krótkie.',
  password_too_long: 'To hasło jest za długie.',
  breached_password: 'To hasło wyciekło w jednym z naruszeń danych. Wybierz inne.',
  password_not_set: 'To konto nie ma jeszcze hasła. Ustaw je przez reset hasła.',
  password_unchanged: 'Wybierz nowe hasło, inne niż obecne.',
  email_in_use: 'Ten adres e-mail jest już używany.',
  email_unverified: 'Najpierw potwierdź swój adres e-mail.',
  account_locked: 'Zbyt wiele nieudanych prób. Logowanie jest wstrzymane, spróbuj później.',
  account_disabled: 'To konto jest zamknięte. Skontaktuj się z pomocą, jeśli to pomyłka.',
  captcha_failed: 'Weryfikacja zabezpieczeń nie powiodła się. Spróbuj ponownie.',
  captcha_unavailable: 'Weryfikacja zabezpieczeń jest teraz niedostępna. Spróbuj za chwilę.',
  rate_limited: 'Zbyt wiele prób. Odczekaj chwilę i spróbuj ponownie.',
  session_expired: 'Twoja sesja wygasła. Zaloguj się ponownie.',
  fresh_auth_required: 'Ze względów bezpieczeństwa potwierdź hasło, aby kontynuować.',
  second_factor_required: 'Wpisz kod z aplikacji uwierzytelniającej, aby kontynuować.',
  invalid_second_factor: 'Kod jest nieprawidłowy lub wygasł.',
  two_factor_enrollment_required: 'Włącz weryfikację dwuetapową, aby kontynuować.',
  action_required: 'Dokończ kroki wymagane przez konto, zanim przejdziesz dalej.',
  forbidden: 'Nie masz uprawnień do tej czynności.',
  self_target: 'Nie możesz tego zrobić z własnym kontem.',
  last_admin: 'Każda organizacja potrzebuje co najmniej jednego administratora.',
  oauth_failed: 'Logowanie przez tego dostawcę nie powiodło się. Spróbuj ponownie.',
  oauth_link_required:
    'Zaloguj się najpierw swoją zwykłą metodą, a potem połącz tego dostawcę w ustawieniach konta.',
  oauth_account_in_use: 'To konto dostawcy jest już połączone z innym kontem.',
  oauth_reconnect_required: 'Połączenie z tym dostawcą wygasło. Zaloguj się przez niego ponownie.',
  last_sign_in_method: 'Dodaj inny sposób logowania, zanim usuniesz ten.',
  internal: 'Coś poszło nie tak po naszej stronie. Spróbuj za chwilę.',
} satisfies ResultMessages;

const messages = { pl };

/** On the server: the message for a refusal, in the user's language, English when it has no map. */
export function showRefusal(failure: AuthFailure, locale: string): string {
  return messageFor(toPublicError(failure).code, { locale, messages });
}

/**
 * On a client that received only `{ code }` from the server. A
 * string that is not a code (a newer server's code, a typo) answers the
 * `internal` message, never the string itself.
 */
export function showCode(code: string, locale: string): string {
  return messageFor(code as Parameters<typeof messageFor>[0], { locale, messages });
}
