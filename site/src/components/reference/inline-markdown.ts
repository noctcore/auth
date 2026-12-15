/**
 * One line of inline Markdown for the reference tables (ConfigTable,
 * ResultCodeTable): `code`, [text](/auth/...) and **bold**, nothing else,
 * with everything else escaped.
 */
export const escapeHtml = (text: string) =>
  text
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;');

export function inline(text: string): string {
  const codes: string[] = [];
  let html = escapeHtml(text).replace(/`([^`]+)`/gu, (_, code: string) => {
    codes.push(`<code>${code}</code>`);

    return `\u0000${codes.length - 1}\u0000`;
  });

  html = html
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/gu, '<a href="$2">$1</a>')
    .replace(/\*\*([^*]+)\*\*/gu, '<strong>$1</strong>');

  return html.replace(/\u0000(\d+)\u0000/gu, (_, i: string) => codes[Number(i)] ?? '');
}
