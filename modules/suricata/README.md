

https://github.com/user-attachments/assets/417a7589-e190-47ea-bad4-1145c0c07bd1

<!-- SPDX-License-Identifier: Apache-2.0 -->
# suricata: the network sensor

Fills the `network-sensor` slot (provisional: no contract yet, [ADR-0049](../../docs/adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md)
decision 4) with Suricata from the OS package on a **capture host**: a physical sensor box or a
guest. It is not a container: a capture needs the host's NICs and raw sockets, which the
`compose_app` guardrails refuse by design.

| Piece | What it does |
|---|---|
| Package | `suricata` pinned by exact package version, plus `suricata-update` and `logrotate`. |
| `suricata.yaml` | `af-packet` on every capture interface; two eve logs; HOME_NET included from the generated file. |
| HOME_NET | The module's `suricata_enroll` role (called by this role) renders every address of every enrolled guest, extra addresses and IPv6 included, and tests it with the whole configuration before it goes live. |
| Deploy gate | A full `suricata -T` of the live configuration and ruleset before any restart (LL-281). A failed gate restores the previous configuration and stops the run; the running sensor is untouched. |
| Rules | `suricata-update enable-source` for each configured source (it ships with none enabled, so a never-enabled feed loads only the decoder rules and nothing says so), one fetch at install, then daily: the timer `hnx-suricata-rules` runs `suricata-update` (which loads the result with `suricata -T` and keeps the previous rules if that fails) and `suricatasc -c reload-rules`. A source that cannot be downloaded fails the run. A converge fetches at once when the file is past `suricata_rules_max_age_hours` (72). |
| Thresholds | `threshold.config` rendered from `suricata_thresholds` and tested by the gate; a change alone is applied with `reload-rules` (no restart). The default bounds the per-packet TCP stream-event rules (invalid ack, out of window, retransmission: 2210020/21/29/44/45/46/50/51/53/56/61) to one alert per source per minute (`type limit, track by_src`): once the engine loses one fast flow's sequence state (capture drops, a reassembly memcap) these fire on every packet, ~1,400/s for hours from one SMB backup flow on 2026-12-06. They still alert, bounded, and the `tcp.*` stats still count every event. Handshake and injection events are not bounded. |
| Capture filter | `suricata_capture_bpf_filter` (empty by default) is a tcpdump-syntax BPF filter put on every af-packet interface. It keeps known bulk flows off the capture path, named by host pair and port: a backup host writing to a NAS across the mirrored uplink is a long, fast flow the capture cannot keep up with, so its dropped segments desynchronise the engine and the thresholds above only bound the alerts it then raises. **Excluded traffic is not inspected at all**, so name only flows you would not alert on, as narrowly as you can. Quotes, `;`, backslashes and newlines are refused. |
| Logs | `eve.json` (pipeline) and `eve-alert.json` (alerts only, SIEM agent). One rotation file owns the module's logs and every `*.log` (the package's own is removed: two files naming one log make logrotate fail every run). They rotate through the distribution's daily logrotate with a `maxsize` bound (LL-145: an unbounded eve log reached 131 GB; an hourly check needs a catalogued fleet unit, below). |
| Unknown settings | A `suricata_*` variable this version does not have stops the run, the check playbooks included, and is named: Ansible would ignore it, so a deployment written for a newer version would converge with the old behaviour. |
| Metrics | A catalogued timer (`hnx-suricata-metrics`, every 5 minutes) writes `hnx_suricata.prom` (packets, kernel drops, `tcp.insert_data_normal_fail`) into `suricata_textfile_dir` for the node exporter; the metrics service alerts on a drop ratio over 5 %, reassembly insert failures over 1 % of the packets and a blind export. `hnx_network_sensor_rules_timestamp_seconds` says when the rules were last fetched. The host must run the metrics agent, or nothing reads any of this and a failed rule update reaches nobody. |
| Health | Service active, **capture running** (kernel packets > 0), **kernel drops under a bound** (default 5 % of captured), **rules fetched within the bound**, **eve output growing** (a stats heartbeat is written every `suricata_stats_interval`, so a quiet network still writes); `tcp.insert_data_normal_fail` is read and reported, and fails health above `suricata_max_insert_data_fail` when that is 0 or more. |

## Not in this module yet

* **Hourly rotation check.** Rotation runs with the distribution's daily logrotate; a tighter check
  would need its own catalogued fleet unit.

## Criteria

The module contributes four [criteria](criteria/criteria.yml), run on the sensor host (`runs_on: sensor`) by
`hnx invariants units` and role `criteria_runner`. They read what the engine wrote: the eve log's stats records and
the rules file. The engine's command socket is root's, and a criterion never runs as root. Exit 100 (could not
measure) when a file cannot be read or too little is written yet: never a pass.

| Criterion | Red when | Settings (default) |
|---|---|---|
| `suricata/capture-running`, every 15 minutes | no stats record for N minutes, records and not one packet counted in N minutes, or the engine still writes the rotated file | `suricata_criteria_stopped_minutes` (30) |
| `suricata/capture-drops`, hourly | kernel drops over the window above the share | `suricata_criteria_drop_minutes` (60), `suricata_max_drop_ratio` (0.05), `suricata_criteria_min_packets` (1000) |
| `suricata/rules-current`, daily | no ruleset, or older than the bound | `suricata_rules_max_age_hours` (72); not judged while `suricata_rules_update` is false |
| `suricata/rules-loaded`, hourly | the engine loaded no rule, or failed to load more than the bound | `suricata_criteria_max_rules_failed` (0) |

A quiet night is not a stopped capture: the heartbeat is written whether or not packets arrive, and a mirrored home
network still carries ARP, DNS and time sync. Any packet in the window passes.

Cost: a run reads the eve log from its end back over its window (the rule-load run only to the last record). On a
busy sensor writing about 270 MB an hour that is some 135 MB every 15 minutes for the capture and 270 MB an hour
for the drops. One run reads at most 4 GB and then says it could not measure, unless what it read is already red.
The check's account reads the eve log and the rules because the engine leaves them `0644` in a `0755` folder, by the
umask it inherits; a stricter one makes the criteria say they could not measure.

A last record stamped more than five minutes ahead of the clock (it was set back) is not judged.

Not covered: a mirror that still shows only a few switch frames, one dead interface of several (the engine's counters are summed), a `reload-rules` that failed (the
engine keeps its rules; the rule timer's last-run record says it), and whether the logs reach the pipeline.

The role creates the account `hnx-suricata` and writes `/etc/hnx-modules/suricata/criteria.json`. The site adds the
account to `criteria_runner_users`; the host needs the `hnx` runtime and role `criteria_runner`.

**The enroll role** is this module's, in `modules/suricata/roles/suricata_enroll`. A playbook that names it (the
baseline playbook's central `network-sensor` play does) needs that `roles` folder on its `roles_path`, beside
`ansible/roles`.

## Shipping (who reads what)

* **Log pipeline.** The `vector` module's agent on this host tails `/var/log/suricata/eve.json`
  (JSON lines, `event_type` field; `community_id` on every event). The remap to OCSF
  `network_activity` and `detection_finding` and the label (`hnx_runtime`, `hnx_tlp`) live in the
  `vector` module, not here. Coordinate through its README; this module only guarantees the path,
  the format and rotation.
* **SIEM manager.** The SIEM agent control (`siem-agent`, its own module) reads
  `/var/log/suricata/eve-alert.json` as a JSON localfile. This role adds that `<localfile>` block
  (its own marked `<ossec_config>` section, which the agent merges) when `/var/ossec/etc/ossec.conf`
  exists, and says so in the run when it does not. It never installs the agent.
* The lab's own sensor rules are native rules in the overlay's `lab/modules/wazuh/detections/native/`
  (decision 2), not content of this module. Upstream rules are product content.

## What the overlay adds

* `lab/modules.yml`: slot `network-sensor`, provider `suricata`, an instance id (the registry row's
  key, e.g. `sensor`), placement `sensor: <host>`; `grants.egress.suricata.sensor: [internet]` for the
  rule feed.
* `lab/services.yml`: the row exactly as bound (`host:` the sensor host, `version: 7.0.10`).
* Host vars for the sensor host: `suricata_capture_interfaces` (the NICs, by their stable names),
  and `suricata_guests`, which the baseline-playbook target already computes for the
  `network-sensor` control (`suricata_enroll_guests`; the same list).
* Optional: `suricata_external_net`, what the rules call `$EXTERNAL_NET`. `!$HOME_NET` (default): inbound signatures never match
  between two enrolled guests. `any`: they do, and outbound signatures also match that traffic, so expect more alerts.
* No secrets: the module has no credential.

## Re-homing the old-lab sensor mini PC (physical host)

The mini PC is an old-lab host (a container Suricata and a Zeek stack, a Velociraptor server, three
capture paths: a USB NIC on the switch mirror, and two GRE taps from the old hypervisors). Re-homing
it makes it a new-lab sensor host managed from the overlay; the old-lab stack is left until the
module's health is green, then stopped and removed (nothing is deleted: its data is a rotating
buffer).

1. **Prove the capture path before touching software.** From the host: `ip -s link show <capture
   NIC>` shows the packet counter rising with the mirror cabled; the NIC is unmanaged by the host's
   network manager (otherwise it can win the default route and take the host off the network, LL
   on the mirror-NIC incident) and holds **no address** (this role's readiness refuses an address).
2. **Name the host in the overlay** as a `kind: host` machine of the new lab (the guest model has no
   VM for it), in the management zone, reachable by the deploy account with passwordless sudo.
3. **Apply the module** with `suricata_service_manage: false` first (a dry build): package, config,
   rules, HOME_NET and the `suricata -T` gate run; nothing starts. Read the gate's result.
4. **Cut over** in one window: stop the old container Suricata, then run the module with
   `suricata_service_manage: true`. The two never capture the same NIC at once (the old one is
   stopped first; the module's service is started after the gate).
5. **Verify** with the role's `health` hook (capture, drops, growth), then confirm alerts arrive: an
   ET test signature from a guest through the mirror produces a line in `eve-alert.json` and, once
   the pipeline modules are live, an alert in the SIEM.
6. **Remove the old stack's own jobs** once health is green: its timers (rule update, log rotation,
   scans) keep running against the stopped containers and fail, or download rules nothing reads.
   Do it in a play, so a redeploy cannot bring them back.
7. **Rollback:** `systemctl disable --now suricata`, and start the old
   container again (`docker compose up -d` in its project directory, untouched). The module keeps the
   previous `suricata.yaml` beside the live one (`.hnx-prev`).

The mini PC has one wired NIC that is down, a USB NIC on the mirror and a wireless management link;
the GRE taps arrive over the management link. For anything but a light guest mirror a wired path is
better: see the hypervisor mirror below.

## Hypervisor mirror (guest-to-guest traffic)

A switch mirror never sees two guests of one hypervisor talking over its bridge. The platform
already renders the fix: a node's `_nodes.yml` entry `mirror: {to: <nic>, bridges: [...]}` and
`hnx guests render --target node-mirror` write `hnx-mirror.sh` plus a systemd timer
([compute model](../../docs/compute-model.md#node-mirror)). It uses only `tc` matchall + `mirred`
(in-tree, standard: no kernel module is built or loaded), it puts the filter on each **guest port's
ingress** (`fwpr<vmid>p<n>`, `tap...`, `veth...`), changes nothing about the guests or the bridge, and
`--remove` takes every filter off again.

Two ways to carry the copies to this sensor; the module works with either as a second capture
interface:

* **Direct cable (preferred):** a spare, addressless NIC of the node (`to:`) cabled to a second
  capture NIC on the sensor. No load on any shared network.
* **GRE tap (no cable):** a `gretap` device on the node (`ip link add <name> type gretap local <node
  mgmt address> remote <sensor address>`) used as `to:`, and a matching `gretap` on the sensor listed in
  `suricata_capture_interfaces`. It reuses the management network, so bound the guest set (`bridges:`)
  and watch the health hook's drop ratio.

**Safe apply on a hypervisor (a host change: needs the operator's go):** render, read the script,
run `sh -n` and a `--check` style dry read (the generator's own output is deterministic and the script
refuses a missing `to`, a bridge or bond port, an address on `to`, or an OVS bridge before it changes
anything); run it once by hand, confirm with `tc filter show dev <guest port> ingress`
and a `tcpdump -c 20 -i <to>` that copies appear; only then enable the timer. **Rollback:**
`/usr/local/sbin/hnx-mirror.sh --remove` and `systemctl disable --now hnx-mirror.timer`; the guests'
networking never changed, so nothing else needs undoing.
