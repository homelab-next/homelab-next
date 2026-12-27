---
group: Fixed
---
tests: the test of the version of an uninstalled checkout reads it in a fresh interpreter instead of reloading the package in the test worker, where what stood on the shared import path decided the answer and the full run failed now and then.
