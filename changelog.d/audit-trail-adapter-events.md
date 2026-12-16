---
group: Fixed
---
module `audit-trail`: the receiver accepts the flat payload agentmetry's hooks and relays post (`source_app`, `event_type`, `tool` ...) and makes it a canonical event. Such an event was accepted before, but its row had no app, action, tool or ATT&CK tag.
