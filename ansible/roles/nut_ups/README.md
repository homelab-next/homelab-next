<!-- SPDX-License-Identifier: Apache-2.0 -->
# nut_ups

NUT for a host with a USB UPS: the driver, upsd and upsmon, and a checker that writes metrics and
forces a shutdown under a charge floor. Settings: [defaults/main.yml](defaults/main.yml).

**A unit that reports a fixed runtime.** Some units report a nominal `battery.runtime` (for
example 180) while the battery lasts much longer, and raise `LB` from it. upsmon acts on `LB`,
so such a host shuts down in seconds. Set `nut_ups_ignorelb_charge_percent` (for example 30):
NUT then uses `ignorelb` with that charge limit and a runtime limit of 0. The unit has to report
`battery.charge` for this to work.

Serving other hosts (the module [ups](../../../modules/ups/README.md)):
`nut_ups_listen_addresses`, a certificate and `nut_ups_remote_users`.
