---
'@noctcore/auth': patch
---

`createAuth` reuses an `email.domainPolicy` rule list it has already resolved under a built-in `email.normalize` policy.

It matters with a long list such as `disposableDomainRules`, which a process that builds several instances
resolved every time. A list is resolved again when its entries have changed since, and a custom
`email.normalize` function resolves it for every instance.
