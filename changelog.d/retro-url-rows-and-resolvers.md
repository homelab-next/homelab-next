---
group: Fixed
---
- retro: a URL indicator now matches `http_activity` rows that store only the path (compared as host and path, without
  the scheme); before, such a row could never match, so the sweep reported no URL hits. Rows without a host name still cannot match. Big public resolvers are stored
  as never searched.
