---
group: Fixed
---
restore drill: teardown now unmounts whatever the drill itself mounted, instead of asking `os.path.ismount` first. On guest:hnx-staging that query answered "not a mount point" for a live mount, so the umount was skipped, the read-only mount kept the loop device attached and the scratch work directory (a mount point) could not be removed: "teardown failed: scratch space is still there; ... /dev/loopN is still attached" on 2026-12-09 to 12-16, and a leaked loop device and mount each night until cleaned by hand. The `ismount` query is kept as a second check.
