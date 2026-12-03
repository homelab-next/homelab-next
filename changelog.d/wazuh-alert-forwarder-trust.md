---
group: Fixed
---
SIEM alerts reach an https intake again: the manager's own Python found no certificate authority, so every post was held and none delivered; the integration's entry script now names the image's OS trust store (or `wazuh_alert_forward_ca_file` for a private CA), and verification stays on. The outbox now evicts and flushes by age instead of by file name, and every outcome is logged to `logs/integrations.log`.
