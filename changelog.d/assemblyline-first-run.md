---
group: Fixed
---
Module `assemblyline`: the fixes of its first run on a guest. The rust components start (a classification file is written, and no comment in the configuration looks like a variable), the scaler and updater can read the image's code without capabilities, the analysis services reach the service API and register, a changed configuration recreates the containers even after a failed start, the probes match what each image has, and the UI has 4 GB. New: `assemblyline_update_proxy`. Role `docker_engine`: `docker_engine_address_pools` sets the ranges new networks come from (default: unchanged).
