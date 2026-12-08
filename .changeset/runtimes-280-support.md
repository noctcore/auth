---
'@noctcore/auth': patch
---

The core's suites now run in CI on Bun, Deno and Cloudflare workerd, with a new runtime support page.

No code changed. On Cloudflare Workers the OAuth plugin needs the `fetch_redirect_error` compatibility flag, because its HTTP client sends `redirect: 'error'`; the page says how to set it.
