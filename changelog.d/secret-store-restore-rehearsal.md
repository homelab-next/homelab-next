---
group: Added
---
A rehearsal of the secret store's return from its snapshot, on throwaway servers of the pinned release, in CI and every night. `docs/recovery.md` is corrected from it: a restore needs an initialised server, the file's sha256 is checked by hand, and `bao operator generate-root` does not work without a token (use the admin socket).
