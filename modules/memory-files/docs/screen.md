<!-- SPDX-License-Identifier: Apache-2.0 -->
# `screen`: what is asked, and where the text goes

Part of [memory-files](../README.md). It asks the question `memory-entry-fit` once per distinct
entry, always loaded and most copied first: `belongs`, or why not (`procedure`, `copied`,
`instruction`). No confident answer is `person`. A new question version asks again.
**Not calibrated: a mark is a hint, nothing acts on it.**

It needs `role_table` (the site's model roles) and `gateway_url` (the gateway that serves them;
`allow_plaintext: true` if it listens without TLS) in the configuration, starts only when both roles
stay inside the site, and follows no redirect. The key is read from `HNX_DECIDE_KEY` or `--key-file`.
`screen` sends at most `calls_per_minute` requests (20) in 60 seconds and waits out an HTTP 429.
A retry the wait wins is not counted as an unanswered ask; only the final try, which gives up, is.

**Where the text goes.** For such a role the gateway runs no prompt check, holds nothing and writes
no text to its usage log (`orchestrator/internal/gateway/call.go`), but when a backend answers with
an error, up to 240 bytes of the backend's own message, which may quote the request, go to the
gateway's log and, for a refused request, its usage record (`upstream.go`, `upstream_error.go`).
