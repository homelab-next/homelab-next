---
group: Fixed
---
forge provider: after the role created or updated the OpenID Connect source the running service still held the old one, so sign-in failed (`unauthorized_client` after a new client secret) until someone restarted it. The role now restarts the service once and waits for it; a run that stopped in between is caught up by the next one.
