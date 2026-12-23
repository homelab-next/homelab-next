---
group: Fixed
---
`agent_users`: adding the controller to the profile groups no longer creates its missing home folder. The `user` module creates the home of an existing account unless told not to, so `/nonexistent` appeared on the host, closed to every other user, and any look under it then failed with "permission denied" instead of "not there". A folder made this way stays until it is removed by hand.
