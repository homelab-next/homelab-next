---
group: Changed
---
lake: the blue planner no longer hunts generic observables (PRJ-069 step 9). A lead's `config.yaml` and `os.environ` had given 2148 meaningless hits on one case. Names every network talks to (search, OS and package updates, code hosting, CDNs, object stores), addresses of a CDN or a public resolver, file names every project has and dotted code references are left out of the hunts and listed in the note with the reason, as RFC 1918 and carrier-grade addresses already were. The lead's CVE ids are still always hunted. `hunt.ignore_generic: false` in the settings turns it off.
