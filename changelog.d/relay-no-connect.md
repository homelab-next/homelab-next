---
group: Added
---
The update relay can hold a client to plain http (`plain_http_only`): no CONNECT, GET and HEAD only, no request body, a URL limit (`update_relay_plain_url_max`). Off by default; other clients keep the same rules.
