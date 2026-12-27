---
group: Added
---
A registry row may say where its fleet-stop file lies (`fleet_stop_dir`, platform/service 2.22), and `hnx recovery ups plan` now creates the gateway's and the broker's stop files as well as the controller's without `--stop-point`, which replaces what is found on a machine. The gateway, broker and orchestration roles refuse a setting that disagrees with the row; a controller row without the field means the default directory, so a site with another one must declare it.
