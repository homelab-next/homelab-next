<!-- SPDX-License-Identifier: Apache-2.0 -->
# daily-brief: export and import shown on staging (2026-12-22)

ADR-0008 decision 3, dataset `briefs`. A staging guest, invented data: the lake names came from the
example registry, so no lake was read, and the reader password was a made-up string.

1. Runtime release from this module's branch (role `hnx_runtime`, its own prefix), then
   `playbooks/install.yml`: 11 changes, a second run 0.
2. A brief written by the installed command, run as the README's "missed day" line runs it: both
   sources could not be read, and the brief says so (exit 1). Two invented briefs beside it.
3. `export`: the folders are root's, the three files the service user's.
4. The three briefs were removed (0 files left), then `restore` from the export: the same three
   sha256 sums, mode 0640, the service user's. A second restore changed nothing.
5. `brief show` read a restored brief. A restore from the wrong folder level failed. Then
   `playbooks/remove.yml`, and what the proof had made was deleted from the guest.

| brief | sha256 before the wipe and after the import |
|---|---|
| 2026-03-09 | `fc720a157a5c0d9389bebaca059b8243ed7d2e3f547847318bebc7a76b06b0c4` |
| 2026-03-10 | `727ca896ca1a36043380d605e094cd0ed1303cfb1d3b3efad2ac6a0fa4b3c1c7` |
| 2026-12-20 | `bb82874e126fcbe03d69fc94945d6015efa53fe11f17d63a2eb70cc9155d7377` |

An earlier run the same morning, on the same guest, also showed: the installed unit runs (exit 1,
its last-run record says so; the unit's command path was the proof's prefix), `health` and
`backup` pass, and with a reader group a restored brief keeps that group.
