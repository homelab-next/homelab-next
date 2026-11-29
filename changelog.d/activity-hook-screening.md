---
group: Fixed
---
Agent-activity hook: detail is redacted on the client for `--post` as well as `--spool`, string by string before JSON-encoding and over the whole field before it is cut to the field cap (a token straddling the cut, or a double-quoted `password="..."` in tool input, is no longer stored); the shared screener's quoted-value rule reads backslash-escaped quotes; and `--post` refuses plain `http://` unless `--allow-loopback-http` is given (then literal loopback IPs only, never `localhost`).
