---
group: Security
---
the SIEM alert integration sends the intake's bearer token only over https (or http to loopback): `wazuh_alert_forward_url` must be https and `custom-hnx-alert` refuses any other hook URL before sending.
