---
group: Added
---
the OpenProject adapter of `projects` can export and import its work project (feature `portable`, off unless a target sets it); comments, attachments and time entries are not moved. Run against a 15.5.1 server, it now also works there: the item's version is kept in `hnx state` (the product's lock version starts at 1 and moves by itself), a parent keeps its own due date, dates on non-working days are not moved, and `precedes` links are read back. The sync role also needs "manage work package hierarchies". After the update, the next write of an existing item sets it to manual scheduling, so its dates no longer follow its children's.
