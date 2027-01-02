---
group: Fixed
---
- **A failed job's reason names the cause.** The dispatcher reads this run's whole log (32 MiB at most), not only its end,
  and prefers the line that names the error to the closing "step 1 failed". ([controller](docs/orchestration-controller.md))
