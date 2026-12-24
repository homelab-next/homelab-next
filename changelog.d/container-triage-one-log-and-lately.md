---
group: Fixed
---
Container crash triage: one container whose log cannot be read (logging switched off) no longer makes the whole host answer "docker could not be read"; that container is judged from `docker inspect` alone and its record says `log_unreadable`. A container that restarted three or more times long ago and has run since no longer counts as looping: it must be restarting now, be unhealthy, or have started within the last three hours.
