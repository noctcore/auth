---
'@noctcore/auth-nextjs': patch
---

`@noctcore/auth-nextjs` now loads outside a bundler: it imports `next/headers.js`, so Vitest and plain Node scripts can import it.

The adapter imported `next/headers` without an extension. `next` has no `exports` map, so Next.js and bundlers resolved it but Node's ESM loader threw `ERR_MODULE_NOT_FOUND`, for example in a Vitest test that imports your auth module from `node_modules`. Behaviour inside Next.js is unchanged. Apps that worked around this with `server.deps.inline` can remove that setting.
