---
group: Fixed
---
The nightly test run on the oldest supported Python failed on a test that skips there with a reason the skip policy does not allow. The reason is right now, and a test checks the reason of every skip by Python version, so a pull request shows it.
