---
group: Added
---
module manifest `patches` (ADR-0051 decision 12, implementation step 5): a provider lists each patch it carries against the upstream artifact it runs as `{path, sha256, applies_to, patched_sha256, reason, upstream}`. `hnx modules check` refuses a listed patch whose file has another digest and a patch file under the module (`patches/`, or any `*.patch` or `*.diff`) that no entry lists. `hnx modules patch-build --module DIR --artifact FILE --out DIR` is the build: it checks the artifact's sha256 against `applies_to` before unpacking it, applies the patches exactly and in order (no fuzz, no offset), and fails when the tree's digest after a patch is not its `patched_sha256`. `upstream` is `not-offered`, `offered`, `refused` or `accepted <version>`.
