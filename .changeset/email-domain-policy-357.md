---
'@noctcore/auth': minor
'@noctcore/auth-trpc': minor
---

`email.domainPolicy` denies email domains (or allows only yours) at every door that brings an address in, and `@noctcore/auth/disposable-domains` ships a list of throwaway mail domains.

Docs: /build/email-domains/

The policy is `{ allow?, deny? }` lists or a function of the domain answering `'allow'` or `'deny'`. It reads the domain the `email.normalize` policy produced, and its entries go through the same normaliser when `createAuth` starts, and both sides are then compared in one canonical spelling, lowercase punycode without trailing dots, so case never matters, an entry in Unicode matches an address in punycode and the other way round, and a trailing dot (an ideographic or fullwidth full stop included) changes nothing, whatever the normaliser keeps. A domain with nothing left once its dots are removed is refused. A function gets the domain in that spelling (`xn--bcher-kva.de`, never `bücher.de`). `example.com` matches that domain only; `*.example.com` matches its subdomains at any depth, never the domain itself, by whole labels. `deny` wins over `allow`. A function that throws or answers anything else denies the address, and the error is logged with its class name only.

It is asked at sign-up, an email change request and its confirm (again, since a function policy can change in between; the refused code or link is spent), creating an invitation, accepting one (with or without a session) and signing up through one (again, since the rule can change after the invitation is sent; a refused invitation is not spent), and when a first OAuth sign-in would create an account. Sign-in, password reset and an OAuth sign-in to an existing account are not asked: an account whose domain is denied later keeps working. Reverting an email change puts the old address back without asking, so takeover recovery is never blocked. `auth.admitsEmail(email)` gives your own doors (admin create, imports) the same decision.

A refused address is answered with the new public code `email_domain_not_allowed` (reason `email_domain_denied`; `BAD_REQUEST` in the tRPC error map), decided from the domain alone before anything is looked up by the address, so a denied address with an account and one without get the same answer after the same store calls, and sign-up hashes no password for either. The code does reveal which domains are denied. `createAuth` refuses an unknown key, an empty `allow` and an entry the normaliser does not accept as a domain.

`@noctcore/auth/disposable-domains` is a separate entry point, so an app that does not import it carries none of it, and nothing is fetched at runtime. `disposableDomainRules` is each domain and its `*.` rule, ready for `deny`; `disposableDomains` is the plain list and `disposableDomainsSource` its origin: the disposable-email-domains blocklist (CC0 1.0), 10,829 domains at commit `dca9932` of 2026-12-07. The entry adds about 159 KB to each of its ESM and CommonJS builds (about 63 KB gzipped) and ships without source maps. The plugin context gains `admitsDomain` and `parseNewEmail`.
