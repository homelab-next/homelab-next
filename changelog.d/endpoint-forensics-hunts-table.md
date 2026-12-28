---
group: Added
---
velociraptor: the hunt results can go into the lake table `endpoint_forensics.hunts` (TLP red, 400 days), credentials masked. Off unless `velociraptor_server_lake_enabled`; a site switches it on with the steps in the module's README. A sender with its own user sends each hunt once the cycle has marked it done; the criterion `velociraptor/results-in-lake` says when rows are missing, and `queries/new-since-last-hunt.sql` answers what is new or gone on each machine. No alert. With the switch off, an installed site gets `lake/status.json` saying so, and the cycle's mark files become mode 0640.
