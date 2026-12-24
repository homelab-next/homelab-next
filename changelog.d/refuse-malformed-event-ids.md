---
group: Changed
---
event ids: a record somebody needs is never dropped for its sender's id, and no id is repaired into one that two records could share. An alert, agent audit row or activity event whose id is missing or malformed gets an id made from its content (`x-…`), and says so (`data.alert_id_made`, `event_id_made`, or the prefix); two different records give two ids and a resend the same one. A scope denial and a status observation are published even when their text is not Unicode or too long, the same way. No event id is made from repaired text: `derive_event_id` and the controller refuse text that is not Unicode (and the controller an empty key). Well-formed ids give the same event id as before.

The controller also gets a random-input test (`safefs.FuzzOps`) of the helper that reads and writes model-given paths under one folder.
