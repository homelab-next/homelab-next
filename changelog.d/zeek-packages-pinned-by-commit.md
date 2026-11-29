---
group: Fixed
---
The network monitor's script packages (the SSH and TLS-client fingerprint packages) are pinned by full commit instead of by release tag, like the other two, and the role refuses any version that is not a 40-hex commit: a moved upstream tag can no longer change the code built into the capture image.
