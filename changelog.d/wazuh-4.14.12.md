---
group: Changed
---
- `wazuh` 4.14.11 to 4.14.12 ([release notes](https://github.com/wazuh/wazuh/releases/tag/v4.14.12)). The indexer moves to OpenSearch 2.19.8, which has no way back on its data: export before the upgrade.
- `wazuh_agent` 4.14.11 to 4.14.12 ([release notes](https://github.com/wazuh/wazuh/releases/tag/v4.14.12)). Upgrade the `wazuh` module first: an agent must not be newer than its manager.
- `wazuh`: enrolment no longer offers static RSA key exchange over TLS 1.2, as new installations ship it ([release notes](https://github.com/wazuh/wazuh/releases/tag/v4.14.12)). Enrolled agents keep their connection.
