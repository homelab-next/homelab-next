---
group: Fixed
---
- `openproject`: the worker's health check uses `grep`, not `pgrep`, which the app images from 17 on no longer ship; there an install ended red ([module README](../modules/openproject/README.md)).
