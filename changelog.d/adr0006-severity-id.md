---
group: Added
---
ADR-0006 decision 3 is built: `homelabnext/detections/severity.py` maps Sigma levels, alert severities and engine rule levels to the OCSF `severity_id`, `Rule.severity_id` carries it, the `alert.created` event (schema 1.3) carries an optional `data.severity_id` set by the SIEM integration, and the alert intake returns it with each alert and in the page. The ADR's decision 3 and 4 notes are refreshed.
