---
group: Fixed
---
conformance `idp` suite: the `alg-none-rejected` check now runs each unsigned-header forgery through the forgery helper with no scope, `read` and `admin`, so an adapter that honours `alg: none` only on a scoped verify no longer certifies (new mutant `alg-none-accepted-when-scoped`); the lab broker end-to-end harness no longer hands the agent, stranger, relay or audit peer processes any `HNX_SECRET_*` variable.
