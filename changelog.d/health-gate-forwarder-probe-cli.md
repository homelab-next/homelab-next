---
group: Added
---
`hnx lab gate REGISTER`: the post-deploy health gate. Runs the site's invariants register once (optionally on the runner guest over SSH) and adds a runtime-freshness check (every module host's installed wheel against the pin's sha256); exits 0 green, 1 red, 100 when a check could not be made. The alert forwarder gains `--self-test-storm` (renders 60-alert storms and checks the body fits the receiver's 4096-byte limit, posting nothing), and `hnx-lab-probe` gains `lastpost` (the forwarder's last post succeeded recently) and `prom --empty cant` (a series that should exist and does not is "could not measure").
