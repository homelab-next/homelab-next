---
group: Fixed
---
status hub: the lab's `views.yml` is checked by the installed release before it replaces the live file. A file that names a panel or key the release does not know now stops the run and leaves the old menu in place; before, the file was replaced first and the hub refused it at its next start.
