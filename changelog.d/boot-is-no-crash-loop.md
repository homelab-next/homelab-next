---
group: Fixed
---
- `ContainerCrashLooping` and `ContainerRestartingRepeatedly` no longer fire for a burst of restarts that ended, as when a guest restarts. The critical one now waits 8 minutes ([container alerts](modules/prometheus/README.md)).
- The lake writer waits about two and a half minutes for a lake that does not answer, so a restart of the lake's guest fails no unit ([failure behaviour](modules/lake-writer/README.md)).
