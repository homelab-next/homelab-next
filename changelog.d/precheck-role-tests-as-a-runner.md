---
group: Changed
---
- `make precheck` runs the tests of the changed roles and modules as CI's runner would (no network, its PATH, installed modules' folders hidden), so a test that reads the machine fails before the push ([CONTRIBUTING](../CONTRIBUTING.md#before-you-push-make-precheck)).
