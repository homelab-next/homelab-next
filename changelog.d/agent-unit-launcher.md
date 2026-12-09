---
group: Added
---
orchestrator: the agent runner's unit launcher (ADR-0051 step 4): each attempt runs as its own systemd unit as its profile's user, with the run's inputs as credentials, the profile's sealed gateway key, a private output directory and a PID namespace; the controller starts, stops and watches the unit over the system bus, clears runs a crashed controller left, and refuses a host older than systemd 257. `hnx gen agent-units` (`controller agent-units`) renders the templates, grants files and the polkit rule from the compiled profiles.
