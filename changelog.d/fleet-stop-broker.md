---
group: Added
---
broker: the fleet stop (ADR-0047 decision 11, the broker's part). While a root-owned stop file (role `broker_fleet_stop_dir`, off unless set) or the broker's stored flag holds, every agent request is refused `fleet-stopped`. Approval relays get `fleet-stop`, `fleet-start` and `health`; an agent may only request the approval-gated action `fleet.stop`. `hnx fleet` reaches the broker on its socket. Audit 1.8 adds the operations `fleet-stop` and `fleet-start`.
