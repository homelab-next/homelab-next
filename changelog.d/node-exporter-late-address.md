---
group: Fixed
---
Role `node_exporter`: on a host whose address comes late at boot (a wireless link), the exporter tries again every 5 seconds; before, it gave up after five starts within a second ([docs/compute-model.md](docs/compute-model.md)).
