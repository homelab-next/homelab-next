---
group: Changed
---
`notify.page` takes an optional boolean `quiet`: priority 2 and no `rotating_light` tag, for a notice nobody has to act on. No rule uses it yet; without it a page is sent as before. A pack that sends `quiet` needs the new handler and document installed at the broker first.
