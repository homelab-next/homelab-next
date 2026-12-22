---
group: Added
---
module `caddy`: `caddy_trusted_proxies` and `caddy_client_ip_header` (off by default) let the edge take the client's address from a proxy in front of it, such as a tunnel connector on the same host, so its access log names who called instead of the container network's gateway. `remote_ip` stays the direct peer, only addresses and narrow networks are accepted, and each site drops the client's `X-Forwarded-*` so upstreams get what they got before.
