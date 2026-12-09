import type { ReactNode } from 'react';

export interface Note {
  readonly term: string;
  /** `identifiers` in backticks become code. */
  readonly text: string;
}

interface ScreenProps {
  readonly title: string;
  readonly lead?: string;
  /** A line under the heading: why the browser landed here, or what just happened. */
  readonly notice?: { readonly text: string; readonly tone?: 'info' | 'stop' } | null;
  readonly notes: readonly Note[];
  readonly files: readonly string[];
  readonly children: ReactNode;
}

function richText(text: string): ReactNode[] {
  return text
    .split('`')
    .map((part, index) => (index % 2 === 1 ? <code key={index}>{part}</code> : part));
}

/**
 * One screen of the kit: the task on the left, and beside it notes on what
 * the screen shows and which files do it. On a phone the notes follow the
 * task, one tap away.
 */
export function Screen({ title, lead, notice, notes, files, children }: ScreenProps) {
  return (
    <main id="main" tabIndex={-1}>
      <div className="page">
        <section className="task" aria-labelledby="screen-title">
          <h1 id="screen-title">{title}</h1>
          {notice ? (
            <p className="notice" role="status" data-tone={notice.tone ?? 'info'}>
              {notice.text}
            </p>
          ) : null}
          {lead === undefined ? null : <p className="lead">{lead}</p>}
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
              <dt key={`${note.term}-t`}>{note.term}</dt>,
              <dd key={`${note.term}-d`}>{richText(note.text)}</dd>,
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
    </main>
  );
}
