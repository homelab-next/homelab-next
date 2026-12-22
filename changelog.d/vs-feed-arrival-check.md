---
group: Fixed
---
`modules/vulnerability-scanner/` feeds refresh: the job now waits until the manager's database holds the pulled vulnerability tests, restarts the engine once more if they do not arrive within an hour, and fails if they still do not. Before, it ended as a success whether they arrived or not. The unit's time limit is 4 h.
