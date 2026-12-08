// What every screen hands the shell: its heading, its content, and the notes
// that say which pattern the screen demonstrates.
import type { RoutePath } from '../routes';
import type { SessionState } from './session';

export interface Note {
  /** The pattern, short: "Token in the fragment". */
  readonly term: string;
  readonly text: string;
}

export interface ViewOutput {
  readonly title: string;
  /** A string, or the view's own lead paragraph when it changes the text later. */
  readonly lead?: string | HTMLElement;
  readonly body: readonly Node[];
  readonly notes: readonly Note[];
  /** The files behind the screen, named under the notes so a reader can open them. */
  readonly files?: readonly string[];
}

export interface ViewContext {
  readonly session: SessionState;
  /** Goes to another screen; `notice` is shown at the top of it. */
  navigate(path: RoutePath, notice?: string): void;
  /** Asks the server who is signed in again and re-renders the shell's navigation. */
  refresh(): Promise<void>;
}

export interface View {
  /** Who may see it: the others are sent to the sign-in screen or the account. */
  readonly access: 'signed-in' | 'signed-out' | 'any';
  render(context: ViewContext): ViewOutput | Promise<ViewOutput>;
}
