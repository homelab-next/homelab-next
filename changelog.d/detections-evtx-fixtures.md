---
group: Added
---
detections: `hnx detections fixtures run-evtx` sends recorded Windows event-log files (`evtx_fixtures/`, a map of file, sha256 and the `det:` ids that must fire) through the compiled rules with no engine and no host, and reports each det id caught, missed or unscorable (exit 0, 1, 100; a run that could not measure is never a miss). `lint` checks the map. The reader is the new `evtx` extra. See `docs/detections.md`, "Recorded-event fixtures".
