---
group: Fixed
---
Module `misp`: the database gets 600 seconds to shut down (`stop_grace_period`) instead of being killed after 10. Installing it recreates the database container once, and that one stop still has the old 10 seconds: stop the application and then the database by hand first (module README). `compose_app` services accept the new key.
