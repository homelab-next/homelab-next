---
group: Fixed
---
Broker role: `broker_network` given as a text that means off (`-e broker_network=false`, or a quoted "false" or "no") no longer opens the network. The unit template read any text that is not empty as true, so "false" dropped `PrivateNetwork=yes`; it now converts the value first. A real `true` or `false` renders the same unit as before.
