---
group: Security
---
Modules `gitea` and `synapse-cortex`: the steps that run as root inside a folder of the service's user now work there as that user. The `gitea` restore opens the dump and builds the database as root outside `data/`, and stages and swaps inside it as the container's user, whom `data/` must belong to; a swap that is interrupted right after a rename, or told to stop, is undone too, and an interruption after the swap no longer reverses part of it. The `synapse-cortex` seal reads and writes the backup as its owner and gives the manifest and the listing to root on the open files; its `prune` and `discard` remove inside the directory they opened. Owners and modes of the results are unchanged.
