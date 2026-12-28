---
group: Added
---
A registry row may list the secrets it holds and verifies (`credentials`, platform/service 2.23); `hnx registry validate` refuses two holders, a row that holds and verifies one, two verifiers and a held gateway admin key among the listed references. `hnx secrets plan` takes `--registry`, `--profiles` and `--strict`: the names the generators compute, an owner column, and exit 1 on a name without owner or rule. `secrets.yml` takes `max_age`, `local_only`, `exceptions` and `drill` (ADR-0045 steps 3 to 5). A site that changes nothing sees no difference; "Owners, ages and standing exceptions" in docs/private-overlay.md lists what to do before `--strict`.
