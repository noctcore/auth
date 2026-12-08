// Two fixed regions for an action's answer, a polite one and an assertive
// one, both in the page before anything is said: changing the role of one
// region is announced unreliably, and a region added with its text in it is
// often not announced at all.
import { h, replace } from './dom';

export interface Live {
  readonly element: HTMLElement;
  /** A success or progress line, read when the reader is free. */
  say(text: string): void;
  /** A failure, read at once. */
  fail(text: string): void;
  clear(): void;
}

export function liveRegion(): Live {
  const status = h('p', { class: 'form-status', role: 'status' });
  const alert = h('p', { class: 'form-error', role: 'alert' });

  const clear = (): void => {
    replace(status);
    replace(alert);
  };

  return {
    element: h('div', { class: 'live' }, status, alert),
    say(text) {
      clear();
      replace(status, text);
    },
    fail(text) {
      clear();
      replace(alert, text);
    },
    clear,
  };
}
