---
group: Fixed
---
The Velociraptor hunt results sender now names the engine's error (for example `not sent (TrinoError
PERMISSION_DENIED)`), never its message. Its README says which login name to set on an engine that maps
no login names to reader ids (`velociraptor_server_lake_user: module.velociraptor`).
