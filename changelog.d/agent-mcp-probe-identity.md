---
group: Fixed
---
modules/orchestration: health's probe of a profile's network MCP servers runs as the installed template's `User=` and `Group=`, the identity those servers know a run by. It sent its requests as root before, so a server that lists its callers answered 403 and the check failed after a good deploy. Past the 403, a repo server is now asked to list its grants and a vault server's `tools/list` is enough, since neither has a tool without a required argument for every caller. The shared MCP listener reads or closes on a request body it refuses, so the body is no longer parsed as the next request.
