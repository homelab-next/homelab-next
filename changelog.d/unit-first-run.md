---
group: Changed
---
installs: a changed oneshot unit of `hardware_metrics`, `pci_reset_method` and `kernel_module_options` is started once, and the install fails when the run fails (`<role>_run_on_install`, on). `lab_checks_run_on_install` (still off by default) now waits for the run and fails on such a failure; it no longer starts with `--no-block`.
