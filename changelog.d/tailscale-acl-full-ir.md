---
group: Fixed
---
target `tailscale-acl`: a zone grant is now narrowed to what every tailnet guest of the destination zone admits: the site's `service_exceptions` denies (read through the service registry) and the guests' declared `inbound_allow` are held to as well, so the tailnet no longer reaches a host the router and its own firewall refuse. The rendered policy can therefore be narrower than before (a grant a guest does not admit is dropped).
