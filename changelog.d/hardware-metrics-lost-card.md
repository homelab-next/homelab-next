---
group: Fixed
---
Role `hardware_metrics`: once this boot's kernel log shows a lost NVIDIA card (Xid 79 or 154), the collector no longer runs `nvidia-smi` until a reboot (access to a fallen-off card can hard-reset the host). It reports `hw_gpu_lost` from the log, keeps that in `/run` so the alert does not clear when the log rotates, and writes no per-card readings for that host meanwhile, so temperature, power-cap and idle-GPU alerts for its other cards resolve and stay blind until the reboot (`GpuLost` stays firing). An unreadable kernel log fails the collector instead of running `nvidia-smi`.
