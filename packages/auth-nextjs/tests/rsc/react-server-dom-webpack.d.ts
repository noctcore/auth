// The one export the cache test uses; the package ships no types.
declare module 'react-server-dom-webpack/server' {
  import type { ReactNode } from 'react';

  export function renderToReadableStream(
    model: ReactNode,
    webpackMap: Record<string, never>,
  ): ReadableStream<Uint8Array>;
}
