---
group: Fixed
---
role `trivy`: a failed package scan now fails `hnx-trivy.service` (after the reports, `last-run` and the intake sender), so `JobLastRunFailed` sees it. Before, the job read as a success while only `last-run` held the scanner's status.
