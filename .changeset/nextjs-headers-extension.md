---
'@noctcore/auth-nextjs': patch
---

`@noctcore/auth-nextjs` now loads outside a bundler under the `react-server` condition, as Next.js loads server code: it imports `next/headers.js`.

The adapter imported `next/headers` without an extension. `next` has no `exports` map, so Next.js and bundlers resolved it but Node's ESM loader threw `ERR_MODULE_NOT_FOUND`, for example in a Vitest test that imports your auth module from `node_modules`. Behaviour inside Next.js is unchanged. The adapter depends on `server-only`, which still throws outside the `react-server` condition, so a test or script must set it: `node --conditions=react-server`, or in Vitest 5 `test: { execArgv: ['--conditions=react-server'] }` together with `ssr: { resolve: { externalConditions: ['react-server'] } }`. With those settings a test that imports the adapter loads it without `server.deps.inline`.
