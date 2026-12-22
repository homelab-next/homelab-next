---
group: Fixed
---
`tools/ci-local` runs the test jobs as a GitHub runner would see the host: PATH without the operator's home, the folders installed modules leave on a lab seat hidden in a mount namespace of the run's own, and a failing stand-in for `docker` or `podman` where the host has none; `tools/ci-local --exec -- <command>` runs one command that way. Role tests that leaned on a seat passed there and failed on GitHub.
