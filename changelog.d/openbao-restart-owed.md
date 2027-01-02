---
group: Fixed
---
Role `openbao`: clear `<openbao_state_dir>/restart-owed` without restarting when the unit became active after the record was written (e.g. a reboot), and stop `health` and `readiness` from reporting a stale record ([openbao](ansible/roles/openbao/README.md)).
