import type { ReactNode } from 'react';

/** A titled block of the account page; server or client, so no hooks. */
export function Block({
  title,
  description,
  children,
}: {
  readonly title: string;
  readonly description: string;
  readonly children: ReactNode;
}) {
  const id = `block-${title.toLowerCase().replaceAll(/[^a-z0-9]+/gu, '-')}`;

  return (
    <section className="block" aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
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
