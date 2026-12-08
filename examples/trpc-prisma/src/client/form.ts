// Forms with labelled fields, errors tied to their field (aria-describedby,
// aria-invalid), a live region for the form's own answer, and a submit
// button that is disabled while the request runs, so a double click sends
// one request.
import { h, replace, uid } from './dom';
import { describeError, type UserFacingError } from './errors';

export interface FieldSpec {
  readonly name: string;
  readonly label: string;
  readonly type?: 'email' | 'password' | 'text' | 'checkbox';
  readonly autocomplete?: string;
  readonly hint?: string;
  readonly inputmode?: 'numeric' | 'text';
  readonly required?: boolean;
  readonly maxlength?: number;
  readonly value?: string;
}

export interface FormHandle {
  readonly form: HTMLFormElement;
  value(name: string): string;
  checked(name: string): boolean;
  /** Shows a sentence in the form's status region (polite). */
  status(text: string): void;
  /** Shows an error on its field when it names one, else at the form. */
  error(error: UserFacingError): void;
  reset(): void;
}

export interface FormOptions {
  /** The form's accessible name, which tests and screen readers find it by. */
  readonly name: string;
  readonly fields: readonly FieldSpec[];
  readonly submit: string;
  readonly busy: string;
  /** Which field a public code is about: `{ weak_password: 'password' }`. */
  readonly fieldFor?: Readonly<Record<string, string>>;
  readonly secondary?: boolean;
  readonly onSubmit: (form: FormHandle) => Promise<void>;
}

interface BuiltField {
  readonly input: HTMLInputElement;
  readonly error: HTMLElement;
  readonly hintId: string | undefined;
}

/** A password input with a Show button, so a long passphrase can be checked before it is sent. */
function withReveal(input: HTMLInputElement): HTMLElement {
  // A toggle button: the name stays "Show password", aria-pressed says whether it is on.
  const toggle = h(
    'button',
    { type: 'button', class: 'reveal', 'aria-pressed': 'false', 'aria-controls': input.id },
    'Show',
    h('span', { class: 'visually-hidden' }, ' password'),
  );

  toggle.addEventListener('click', () => {
    const shown = input.type === 'password';

    input.type = shown ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(shown));
    input.focus();
  });

  return h('div', { class: 'input-reveal' }, input, toggle);
}

function buildField(spec: FieldSpec): { row: HTMLElement; field: BuiltField } {
  const id = uid(spec.name);
  const hintId = spec.hint === undefined ? undefined : `${id}-hint`;
  const errorId = `${id}-error`;

  const input = h('input', {
    id,
    name: spec.name,
    type: spec.type ?? 'text',
    autocomplete: spec.autocomplete,
    inputmode: spec.inputmode,
    required: spec.required ?? spec.type !== 'checkbox',
    maxlength: spec.maxlength === undefined ? undefined : String(spec.maxlength),
    spellcheck: spec.type === 'checkbox' ? undefined : 'false',
    'aria-describedby': [hintId, errorId].filter(Boolean).join(' '),
  });

  if (spec.value !== undefined) input.value = spec.value;

  const error = h('p', { class: 'field-error', id: errorId, hidden: true });
  const hint = hintId === undefined ? null : h('p', { class: 'hint', id: hintId }, spec.hint);
  const label = h('label', { for: id }, spec.label);

  const control = spec.type === 'password' ? withReveal(input) : input;

  const row =
    spec.type === 'checkbox'
      ? h('div', { class: 'field field-check' }, input, label, hint, error)
      : h('div', { class: 'field' }, label, hint, control, error);

  return { row, field: { input, error, hintId } };
}

export function createForm(options: FormOptions): FormHandle {
  const fields = new Map<string, BuiltField>();

  const rows = options.fields.map((spec) => {
    const built = buildField(spec);

    fields.set(spec.name, built.field);

    return built.row;
  });

  // Both regions exist before anything is announced, so screen readers pick up the change.
  const alert = h('div', { class: 'form-error', role: 'alert' });
  const status = h('p', { class: 'form-status', role: 'status' });

  const button = h(
    'button',
    { type: 'submit', class: options.secondary === true ? 'button secondary' : 'button' },
    options.submit,
  );

  const form = h(
    'form',
    { 'aria-label': options.name, novalidate: true, class: 'form' },
    ...rows,
    alert,
    h('div', { class: 'form-actions' }, button),
    status,
  );

  const clear = (): void => {
    replace(alert);
    replace(status);

    for (const { input, error } of fields.values()) {
      input.removeAttribute('aria-invalid');
      error.hidden = true;
      replace(error);
    }
  };

  const handle: FormHandle = {
    form,
    value: (name) => fields.get(name)?.input.value.trim() ?? '',
    checked: (name) => fields.get(name)?.input.checked ?? false,
    status: (text) => replace(status, text),
    error(problem) {
      const named = [options.fieldFor?.[problem.code], ...problem.fields].filter(
        (name): name is string => name !== undefined && fields.has(name),
      );

      const first = named[0] === undefined ? undefined : fields.get(named[0]);

      if (first === undefined) {
        replace(alert, problem.message);

        return;
      }

      for (const name of named) {
        const field = fields.get(name);

        if (field === undefined) continue;

        field.input.setAttribute('aria-invalid', 'true');
        field.error.hidden = false;
        replace(field.error, problem.message);
      }

      first.input.focus();
    },
    reset() {
      form.reset();
      clear();

      // A revealed password goes back to dots.
      form
        .querySelectorAll<HTMLButtonElement>('.reveal[aria-pressed="true"]')
        .forEach((toggle) => toggle.click());
    },
  };

  form.addEventListener('submit', (event) => {
    event.preventDefault();

    if (button.disabled) return;

    clear();

    // Required fields the browser would flag: point at the first empty one.
    const empty = [...fields.values()].find(
      ({ input }) => input.required && input.type !== 'checkbox' && input.value.trim() === '',
    );

    if (empty !== undefined) {
      empty.input.setAttribute('aria-invalid', 'true');
      empty.error.hidden = false;
      replace(empty.error, 'Fill this in.');
      empty.input.focus();

      return;
    }

    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    replace(button, options.busy);

    options
      .onSubmit(handle)
      .catch((error: unknown) => handle.error(describeError(error)))
      .finally(() => {
        button.disabled = false;
        button.removeAttribute('aria-busy');
        replace(button, options.submit);
      });
  });

  return handle;
}

/** A password field's value exactly as typed (passwords keep leading and trailing spaces). */
export function password(form: FormHandle, name: string): string {
  const input = form.form.elements.namedItem(name);

  return input instanceof HTMLInputElement ? input.value : '';
}
