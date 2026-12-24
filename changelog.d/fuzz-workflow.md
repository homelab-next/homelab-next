---
group: Added
---
CI: a `fuzz` workflow runs Go's random-input tests beyond their seeds: 30 seconds for each target a pull request's Go change reaches, five minutes for every target at night (`tools/fuzz_targets.py`). A failing input is kept as an artifact with the command that runs it locally; a red night keeps one issue. It is not a required check and starts nothing on a pull request without Go changes.
