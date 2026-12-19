---
group: Added
---
A rehearsal test for the OpenBao root-token recovery (LL-566): on a throwaway server of the pinned release it runs init, unseal, revoke root, then mints a new root token from the unseal shares over a root-only unix listener (the shape `openbao_admin_socket` renders). It skips unless `bao` of the pinned version is on PATH (or `$HNX_BAO`), so a version bump is re-proved wherever that binary is installed.
