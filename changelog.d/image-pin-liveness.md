---
group: Fixed
---
The vulnerability scanner's `openvas-scanner` image is pinned to the current `stable` digest (`sha256:4bdb0b37...`): the registry pruned the previous one, so a deploy failed with a 404. New `tools/image_pin_liveness.py` asks each registry (Docker Hub, ghcr.io, quay.io, the Greenbone community registry, any anonymous or Bearer-token one) whether every digest-pinned image in role defaults, compose files and Dockerfiles still exists, and reports a dead pin with the digest its tag serves now (exit 1 dead, 100 could not ask). The weekly `image-pin-liveness` workflow runs it from the default branch and keeps one tracking issue. See CONTRIBUTING.md.
