---
group: Fixed
---
role `restore_drill`: the drill of a guest without `/var/lib/hnx-modules` always failed its teardown. The search for exports left the last directory it had opened open, so the image could be neither unmounted nor detached, and each run left a loop device and a restored image behind. The directory is now closed on every path, and a failed `umount` or `losetup --detach` names its reason in the result. A guest that keeps failing no longer stops the rotation: it is tried every second run and the other guests are drilled in between.
