---
group: Added
---
`modules/keycloak`: sign-ins and admin changes, successes included, now go to the guest's journal (`keycloak_event_log`, on by default), where the guest's log collection picks them up; before, only errors reached the container's own log file and no sign-in was recorded anywhere. Role `compose_app`: a service may set `log_driver: journald`. The next deploy recreates the Keycloak container, so sign-in is down for a moment.
