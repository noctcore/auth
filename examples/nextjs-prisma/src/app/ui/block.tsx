import type { ReactNode } from 'react';

/** The anchor of a block, so the account page can link to it. */
export const blockId = (title: string): string =>
  `block-${title.toLowerCase().replaceAll(/[^a-z0-9]+/gu, '-')}`;

/** A titled block of the account page; server or client, so no hooks. */
export function Block({
  title,
  description,
  status,
  children,
}: {
  readonly title: string;
  readonly description: string;
  /** A badge beside the heading: on or off, linked or not. */
  readonly status?: ReactNode;
  readonly children: ReactNode;
}) {
  const id = blockId(title);

  return (
    <section className="block" id={id} aria-labelledby={`${id}-title`} tabIndex={-1}>
      <div className="block-head">
        <h2 id={`${id}-title`}>{title}</h2>
        {status}
      </div>
      <p className="block-description">{description}</p>
      <div className="block-body">{children}</div>
    </section>
  );
}

/** A small status label: `ok` for a state that protects the account. */
export function Badge({
  ok = false,
  children,
}: {
  readonly ok?: boolean;
  readonly children: ReactNode;
}) {
  return <span className={ok ? 'badge badge-ok' : 'badge'}>{children}</span>;
}

/** Links to the blocks of a long page, under its lead. */
export function BlockIndex({ titles }: { readonly titles: readonly string[] }) {
  return (
    <nav className="block-index" aria-label="On this page">
      <ul>
        {titles.map((title) => (
          <li key={title}>
            <a href={`#${blockId(title)}`}>{title}</a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
