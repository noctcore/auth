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
  readonly lead?: string;
  readonly body: readonly Node[];
  readonly notes: readonly Note[];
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
