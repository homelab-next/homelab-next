---
group: Changed
---
ADR-0065 is accepted (the hub gains four guarded writes: dismiss, undo, send an agent, notification settings; none is built yet) and amends ADR-0013. ADR-0034 decision 3 now says what the edge does with a signed-out request that says it is not a page load: it gets the 401 itself, not a redirect.
