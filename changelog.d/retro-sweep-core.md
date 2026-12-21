---
group: Added
---
`hnx retro sweep` (PRJ-076, first slice): a person's own re-check of old events for a list of indicators (domains, addresses, SHA-256 hashes, URLs). It reads the lake read-only as its own login, one grouped statement per table, span and chunk of at most seven whole UTC days (default look-back 30 days, at most 365), with every value bound; private, loopback, link-local and documentation addresses, ignore-list names and unstored hash types are skipped with their reason. Each sighting is labelled `found_how = retro`, `caught_at_the_time = false`, TLP red. It stores nothing, writes to no `soc` table and notifies no one.
