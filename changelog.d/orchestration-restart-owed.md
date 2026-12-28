---
group: Fixed
---
- **Orchestration: a run that stops half way no longer leaves the controller on what it had.** A
  restart, a token reload or a profile reload stays owed, marked in the install directory, until it
  has succeeded; before, a withdrawn token could stay valid.
