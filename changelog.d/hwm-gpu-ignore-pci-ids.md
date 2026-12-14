---
group: Added
---
role `hardware_metrics`: optional `hardware_metrics_gpu_ignore_pci_ids` (list of `0xVENDOR:0xDEVICE` ids, validated, default none): display-class PCI functions of those ids, such as a legacy console adapter the compute driver never lists, are left out of `hw_gpu_pci_devices` so `GpuLost` no longer fires permanently on such a host; the new `hw_gpu_pci_ignored{driver}` counts what was left out. A compute card that dropped off the driver is still caught.
