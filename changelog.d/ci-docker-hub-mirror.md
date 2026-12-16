---
group: Changed
---
CI on hosted runners asks the public Docker Hub cache `mirror.gcr.io` for images first and Docker Hub second, so a busy runner address no longer fails a job with a refused pull. Images stay pinned by sha256; self-hosted runners are not changed.
