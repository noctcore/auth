---
'@noctcore/auth-nextjs': patch
---

The declarations import `next/server.js`, so they resolve under TypeScript `node16` and `nodenext` module resolution.

Next.js ships no `exports` map, so an ES module consumer under `node16` or `nodenext` cannot resolve `next/server` without the extension, and the adapter's `.d.ts` failed to compile there. The specifier `next/server.js` resolves under `node16`, `nodenext` and `bundler`.
