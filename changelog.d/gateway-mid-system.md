---
group: Fixed
---
gateway: `/v1/messages` accepts a `system` message in the middle of the conversation and passes it on as a system message at the same place (before, 400 "message role must be user or assistant"). Needs a new gateway image.
