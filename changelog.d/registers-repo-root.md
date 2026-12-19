---
group: Fixed
---
Registers build: the repository root that `retired_by` and `incorporated_into` paths resolve against is the nearest real git marker (a `.git` directory with `HEAD`, or a worktree's `.git` file), so an empty `.git` directory left in a shared temporary directory no longer makes a build below it report existing tests as missing.
