/** A text field of a posted form, or '' when it is missing or a file. */
export function field(form: FormData, name: string): string {
  const value = form.get(name);

  return typeof value === 'string' ? value : '';
}
