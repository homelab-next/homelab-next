---
group: Added
---
Ordered UPS shutdown (ADR-0042 step 10): `hnx recovery ups plan` orders each UPS's hosts in reverse start order, the monitoring host last, and `hnx recovery ups run` carries out one host's part (stop files, guests, itself). The new module `ups` installs the runner: off by default, and a dry run unless `ups_shutdown_act` is set. `nut_ups` can serve other hosts over TLS (`nut_ups_listen_addresses`, `nut_ups_remote_users`); without them its files are unchanged.
