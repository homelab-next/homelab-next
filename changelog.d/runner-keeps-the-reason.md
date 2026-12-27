---
group: Fixed
---
agent-runtime-hermes: a failed turn's diagnostic is at most 1792 bytes in all, so the gateway's last error stays in the run's error text however much the runtime wrote. Before, the controller's 2048-byte excerpt could cut that line off. A key that the read limit cut in two is now removed whole. This changes the runtime release's id.
