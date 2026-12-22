---
group: Fixed
---
The retro hunt: an intake cut by the page cap resumes by the lowest id it covered instead of a page
number. Before, attributes deleted on the platform between two pages could be skipped for good,
and attributes added could be stored and sighted twice. A type that got no page is now listed as
unfinished and goes first next time; a reply without an attribute list fails the run. Nothing to
configure.
