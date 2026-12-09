import type { ReactNode } from 'react';

export interface Note {
  /** The pattern, short: "Token in the fragment". */
  readonly term: string;
  /** `identifiers` in backticks render as code. */
  readonly text: string;
}

interface ScreenProps {
  readonly title: string;
  readonly lead?: string;
  /** The line under the heading: a redirect's notice, or a failure (`stop`). */
  readonly notice?: { readonly text: string; readonly tone: 'info' | 'stop' } | undefined;
  readonly notes: readonly Note[];
  /** The files behind the screen, named under the notes so a reader can open them. */
  readonly files: readonly string[];
  readonly children?: ReactNode;
}

/** Note text with `identifiers` in backticks, as text and code elements. */
function richText(text: string): ReactNode[] {
  return text
    .split('`')
    .map((part, index) => (index % 2 === 1 ? <code key={index}>{part}</code> : part));
}

/**
 * One screen: the task on the left, and beside it (under it on a phone) the
 * notes that say which pattern the screen demonstrates and where its code is.
 */
export function Screen({ title, lead, notice, notes, files, children }: ScreenProps) {
  return (
    <div className="page">
      <section className="task" aria-labelledby="task-heading">
        <h1 id="task-heading">{title}</h1>
        {notice === undefined ? null : (
          <p
            className="notice"
            role={notice.tone === 'stop' ? 'alert' : 'status'}
            data-tone={notice.tone}
          >
            {notice.text}
          </p>
        )}
        {lead === undefined ? null : <p className="lead">{lead}</p>}
        {/* On a phone the notes come after the whole task: one tap takes you there. */}
        <a className="notes-jump" href="#notes-heading">
          How this screen works
        </a>
        {children}
      </section>
      <aside className="notes" aria-labelledby="notes-heading">
        <h2 id="notes-heading" tabIndex={-1}>
          What this screen shows
        </h2>
        <dl>
          {notes.map((note) => [
            <dt key={`${note.term}-term`}>{note.term}</dt>,
            <dd key={`${note.term}-text`}>{richText(note.text)}</dd>,
          ])}
        </dl>
        <p className="notes-files">
          In the code:{' '}
          {files.map((file, index) => (
            <span key={file}>
              {index === 0 ? '' : ', '}
              <code>{file}</code>
            </span>
          ))}
        </p>
      </aside>
    </div>
  );
}
