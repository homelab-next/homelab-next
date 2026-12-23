---
group: Fixed
---
Role `needrestart`: a host with two kernel flavours of one version installed (generic and cloud) was reported as waiting for a reboot. `needrestart` names the newest installed release whatever its flavour; both checks (the restart list and the pending-reboot alert) now report a waiting kernel only when a newer release of the RUNNING flavour is installed.
