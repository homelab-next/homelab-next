---
group: Added
---
Module `orchestration`: health runs a post-deploy probe of the agent runner's run units (LL-703; `orchestration_agent_probe`, on by default when the runner is chosen per profile). A transient unit under the INSTALLED template's own `IPAddressDeny=`/`IPAddressAllow=`, syscall filter, address families and capability set asks the gateway's `/healthz` (a bare connect for https), so a unit whose filter cannot reach the gateway (docker's rewrite of the published port to the container's address, a missing loopback) is a failed health check with the fix named, not an exit 70 with an empty journal. No key, no model call, no state change. This is the part of the real-provider-under-the-unit check that CI cannot do, because the addresses are the site's.
