---
group: Changed
---
ansible/roles/broker: every exec handler runs as a system user of its own in a socket-activated systemd unit, and the broker runs none itself (ADR-0054 step 8). Declare each in `broker_handler_units`; a manifest with an undeclared exec action is refused, and the `-proof` manifest-name exemption is gone. `hnx broker serve --handler-sockets DIR` and `hnx broker handler-exec` are new, as are the refusals `handler-unit-unavailable` and `handler-unit-failed`.
