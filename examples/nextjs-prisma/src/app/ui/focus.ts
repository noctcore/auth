/**
 * A ref callback that moves focus to a value shown once (recovery codes, a
 * new API key) when it appears, so a screen reader reads it and a keyboard
 * user lands on it. The element needs `tabIndex={-1}`.
 */
export function focusOnMount(element: HTMLElement | null): void {
  element?.focus();
}
