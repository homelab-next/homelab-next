---
group: Fixed
---
StackStorm module: `--check` no longer fails on a new pack release. Check mode creates no release directory, so setting and reading back the rules' `enabled:` lines is skipped there (with a message that the release would be staged), and a changed wheel's pin is judged on the controller's file. A real run checks what it checked before.
