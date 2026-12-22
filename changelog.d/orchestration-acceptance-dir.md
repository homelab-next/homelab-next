---
group: Fixed
---
orchestration role: `orchestration_acceptance_dir` renders the controller's `acceptance_dir`, so a site can give the controller its acceptance contracts (the role set nothing, and no run was verified). The controller's check refuses an invalid contract before `controller.yaml` is written. The role renders no `tree_root`, so checks that read a run's findings stay unchecked.
