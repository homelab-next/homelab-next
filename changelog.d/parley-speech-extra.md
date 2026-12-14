---
group: Added
---
The runtime release has a `speech` extra (`faster-whisper` and `numpy`) for PARLEY's speech to text, with its hash-locked pins in `constraints/ci.txt` and their licences in `tools/licences.yml`. A host that runs PARLEY lists it in its `hnx_runtime_extras` (`[core, mcp, nats, speech]`); the role's default is unchanged, so no other host installs the engine.
