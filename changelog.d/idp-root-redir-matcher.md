---
group: Fixed
---
edge: the IdP site's root redirect is `redir * /realms/<lab>/account/ 302`. Without the `*` matcher Caddy read the path as a request matcher and `302` as the target, so `/` fell through to an empty 200 (a blank page) instead of the account page.
