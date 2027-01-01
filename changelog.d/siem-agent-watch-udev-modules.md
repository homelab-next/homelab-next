---
group: Changed
---
- Role `siem_agent_watch` watches `/etc/udev/rules.d` and `/etc/modules-load.d` in real time: a file put there and removed before the next scheduled scan was not reported ([defaults](../ansible/roles/siem_agent_watch/defaults/main.yml)).
