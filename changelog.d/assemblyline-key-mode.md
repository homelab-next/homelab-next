---
group: Fixed
---
module `assemblyline`: the front's private key file is now mode 0400 for its owner (it was 0644). The front reads it as the container's root, so nothing else changes; an existing key is narrowed on the next install.
