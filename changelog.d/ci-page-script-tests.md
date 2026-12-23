---
group: Changed
---
CI runs the tests that drive the hub pages' own scripts (`tests/status`): the `test` job installs jsdom from a lock file (`tests/status/jsdom/`). Until now these tests skipped there.
