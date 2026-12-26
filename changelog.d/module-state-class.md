---
group: Added
---
Every module manifest declares its state class, `state`: `none`, `git`, `platform` or `private` (ADR-0040 decision 1). A dataset may name the `recovery` entry that dumps it (or `rebuild`, with `view_of` and `rebuild_from`), and `lifecycle` takes `backup` and `restore` playbooks. `hnx modules check` refuses a class that disagrees with `data:`, a private dataset no recovery entry covers, an entry that covers no dataset and a private module with no backup or restore playbook. What in-tree modules still owe, data they keep that no dataset declares included, is listed in `tools/module_state.allow.yml`, held by the allowlist ratchet. An overlay module without `state` is now refused.
