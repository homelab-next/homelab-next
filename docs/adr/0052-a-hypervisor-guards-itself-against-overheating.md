---
summary: "A hypervisor runs a thermal guard (role thermal_guard): warn, cool, shed and halt steps on CPU, NVMe, GPU and board temperatures; dry-run by default."
summary_of: outline:sha256:319391012f4ba32e
build: built
---
# ADR-0052: A hypervisor guards itself against overheating

- **Status:** accepted (by the operator, 2026-12-18)
- **Date:** 2026-11-30
- **Related:** `hardware_metrics` (control hardware-metrics, the 1-minute census),
  [compute model](../compute-model.md) ("Node notifications"), ADR-0016 (guest baselines)

## Context

The census that reads a hypervisor's hardware (`hardware_metrics`, one run a minute) can report a
thermal event; it cannot act on one: silicon can go from a warning to its own cut-off in well under
a minute, and an uncontrolled cut-off stops every guest and every in-flight storage write at once.
A controlled shutdown shortly before that point is strictly better. The previous host of the lab
had such a guard (a 15 s loop acting on CPU temperature only); the current host has the census and
nothing that acts. It also carries GPU cards bound to the host, which are the most likely source
of heat, run with a power cap and raised fans, and must never be power-cycled by an automation (a
reboot of a guest holding a passed-through card is how a card falls off the bus).

Evidence shape for the current host, read-only, not measured under load: CPU temperature through
the kernel's hwmon (two CPU sensors), NVMe composite temperatures through hwmon, GPU temperature
through the GPU tool on the host (the driver also reports its own slowdown and shutdown lines), and
the board controller's temperature sensors in-band through the local device. A NIC reports a PHY
temperature through hwmon too; it runs hot legitimately and is deliberately not a source.

## Decision

1. Role `thermal_guard` (control `thermal-guard`, per hypervisor) installs one script and a timer
   that fires every minute and runs four **cycles** 15 seconds apart (the schedule page reads
   calendars down to the minute only). All state lives in a state file, so a crash loses nothing.
2. **Sources**, each with its own lines: `cpu`, `nvme`, `gpu`, `bmc`. The host's stage is the highest
   stage any source asks for. A source whose tool or device is not on the host is *absent* (fine
   unless the site marks it `required`).
3. **The ladder:** `warn` (notify only), `cool` (run the configured fan command and lower the GPU
   power cap), `shed` (stop the configured guests, one per cycle, only while still hot), `halt`
   (stop the configured guests, then power the host off only if `halt_host`). Starting lines
   (degrees C): cpu 85/88/92/96, nvme 70/75/80/none, gpu 80/83/88/93, bmc 80/85/90/95; they are a
   reviewed starting point taken from the previous guard (87/92/95) and the cards' own reported
   limits (85 operating, 95 slowdown, 98 shutdown), not measured limits.
4. **No single reading acts.** A stage needs `consecutive` cycles (default 3, 45 s) at or over its
   line. **Hysteresis:** a stage is released only after `clear_cycles` cycles at least
   `clear_margin` under its line, so a reading on a line does not flap.
5. **Dead-sensor fail-safe.** A source with no valid reading for `dead_cycles` is alerted once;
   after `dead_treated_after_cycles` it counts as `dead_treated_as` (default `cool`, reversible).
6. **Dry-run is the default** (`enforce: false`): the guard audits and notifies exactly as it would
   act and changes nothing, until the operator enables enforcement.
7. **Nothing that kills load is built in.** The guests to stop (`shed_guests`, `halt_guests`),
   `halt_host`, the fan commands and the cool power cap are configuration and default to nothing.
   The only guest command the script can issue is a graceful `shutdown`; it never reboots or resets
   a guest, and a test pins that.
8. **Audit and notification.** Every action, taken or only logged, is one line of an append-only
   `audit.jsonl` and of the journal. Messages go straight from the node to the notify server (JSON
   publish, like the node notify target of the compute model), not through a guest, so they work
   when guests are down. Titles are constant and the temperature is in the body, so a status page
   can pair a problem with its recovery. A failed send is recorded and fails the role's health.
9. A textfile (`thermal_guard.prom`: stage, enforcing, per-source temperature and up) lets the
   metrics service see the guard itself; a stale `state.json` fails health.

## Consequences

Deploying the role changes nothing on the host until enforcement is on, so it can watch real
temperatures first. The operator owns three decisions the role will not guess: the fan command for
the board (vendor specific), the guest order for shed and halt (alerting and logs last), and
whether the last resort powers the host off. The GPU fan speed cannot be read through the GPU tool
on a headless card (it reports N/A), so raising fans is a board-controller action. A guard that can
power a host off must itself be reviewed on every change of the line values.

## Alternatives

- **Extend `hardware_metrics` to act.** Rejected: that role is read-only by contract and runs once
  a minute; mixing a state-changing path into it removes its "every collector only reads" property.
- **Port the previous host's daemon unchanged.** Rejected: it acts on CPU temperature only, has no
  dead-sensor handling, hard-codes its guest list, and notifies through a hard-coded address.
- **Only alert on the metrics service's rules.** Kept, in addition (the census feeds them), but a
  rule can report an excursion and never end it.
