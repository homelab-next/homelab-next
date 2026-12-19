---
group: Fixed
---
compose_app's dump timer now fails the role when a service runs a database image its detection does not know (pg-gvm and the like) and no engine is named, instead of installing no dump (LL-722; the vulnerability scanner already names its engine). `vs.py export` of the vulnerability scanner exits 1 and names the task when one started more than a day ago has no finished report, so a lost scan is no longer reported as "no newly finished report" (LL-736).
