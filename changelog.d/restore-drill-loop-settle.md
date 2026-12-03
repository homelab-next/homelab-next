---
group: Fixed
---
Restore drill: after attaching the restored image the drill runs `udevadm settle` and waits (at most 15 s) for the loop device's partition nodes before choosing what to mount, and after `losetup --detach` it waits the same way before calling the device still attached. A drill no longer fails because udev had not caught up ("no partition ... is a root filesystem", "teardown failed: /dev/loopN is still attached"); devices that never appear or never detach still fail the drill.
