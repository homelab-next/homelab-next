---
group: Fixed
---
audit findings, one theme each: the edge access log redacts `X-Api-Key`/`X-Api-Token` and the `key`, `ical_token`, `id_token_hint`, `refresh_token`, `client_secret`, `secret` and `password` query values (purge older archive rows and rotate any key that was logged); the edge conformance adapter's Caddy admin API is a 0600 Unix socket in its private temporary directory; the context service finds a file's title with a linear scan; the intel ingest skips values that cannot be a node and lands the rest of a batch one by one when the store refuses one; the vulnerability findings file is 0640 (`UMask=0027` on the export unit); the MISP cache health probe passes the password in `REDISCLI_AUTH`, not argv; the tailnet auth key is written inside a fresh 0700 directory.
