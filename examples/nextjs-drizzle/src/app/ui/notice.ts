import { messageFor, noticeFor } from '@/lib/messages';

/** A page's query, as Next.js 16 hands it to the page. */
export type SearchParams = Promise<Record<string, string | string[] | undefined>>;

const single = (value: string | string[] | undefined): string | undefined =>
  typeof value === 'string' ? value : undefined;

/**
 * The line a redirect asked the page to show: `?notice=<key>` from the fixed
 * list in src/lib/messages.ts, or `?error=<code>` from the OAuth callback,
 * shown as the sentence for that code. The query never supplies the text.
 */
export async function readNotice(
  searchParams: SearchParams,
): Promise<{ text: string; tone: 'info' | 'stop' } | undefined> {
  const query = await searchParams;
  const error = single(query['error']);

  if (error !== undefined) return { text: messageFor(error), tone: 'stop' };

  const text = noticeFor(single(query['notice']));

  return text === undefined ? undefined : { text, tone: 'info' };
}
