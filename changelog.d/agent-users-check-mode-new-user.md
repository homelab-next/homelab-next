---
group: Fixed
---
- agent_users: `--check` no longer stops at "Read the group's id" for an agent user that does not
  exist yet; it skips that agent's mount unit and says so.
