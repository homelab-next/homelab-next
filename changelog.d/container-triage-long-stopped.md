---
group: Fixed
---
The crash triage no longer diagnoses a container that is not running, never restarted and finished more than seven days ago (Docker keeps marking a stopped container unhealthy, so it came back as `unknown`). The printed result says how many were left out, in the new key `left_out_long_stopped`. A container with no readable finish time, or Docker's zero time, is still diagnosed, and so is one asked for by name with `--container`.
