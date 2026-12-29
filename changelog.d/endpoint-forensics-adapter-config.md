---
group: Fixed
---
velociraptor: the `endpoint-forensics` adapter refused its own setting `config` (the program's config file): `make(program=…, config=…)`, which is how a target file's `config` mapping arrives, raised `TypeError`. `make` now takes its settings as keywords only. The adapter has now run against a throw-away server of the real image (0.77.1), not against a site's server.
