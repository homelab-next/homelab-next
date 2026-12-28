---
group: Fixed
---
velociraptor: the scripts under `/etc/cron.hourly`, `.daily`, `.weekly` and `.monthly` were collected by every hunt and never read, so a planted one stayed unseen. The catalogue now reads `Linux.Sys.Crontab/CronScripts`. The query for what changed compares each source, on each machine, with the last earlier hunt that read it fully, so a hunt that could not read a source hides nothing; a source seen for the first time is listed as `first-look` with its number of rows, not as new. Hunts already marked done are not read again.
