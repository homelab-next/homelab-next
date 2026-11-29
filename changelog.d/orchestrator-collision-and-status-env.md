---
group: Fixed
---
orchestrator (audit findings): the prompt state sanitizer resolves keys that collapse to one line in linear time instead of quadratic; the controller's backend status command runs with a scrubbed environment (PATH, HOME, locale only), so the events token is not inherited by a dumpable child (a status command that needs another variable must read it from its own file).
