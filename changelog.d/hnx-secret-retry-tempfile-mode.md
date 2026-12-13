---
group: Fixed
---
The `hnx_secret` lookup retries a transient OpenBao failure (connection error, timeout, 5xx) up to three attempts with a 1s then 2s pause, and fails at once on a 4xx; `write_temp` (and so the broker's exclusive writes and `replace_temp`) now sets exactly the requested mode with `fchmod` instead of a mode reduced by the umask.
