---
group: Fixed
---
Container crash triage redacted only a few forms of a secret in its evidence lines (`password=`, `token:`, `Bearer`). It now uses the agents' screener for credentials, so keys such as `POSTGRES_PASSWORD=`, `client_secret=` or `apikey=`, `--password X`, `Authorization: Basic`, quoted JSON and dict values and URL passwords are redacted too, and whatever follows `password=` or `token=` up to a space. The screener itself now also redacts the password of a URL with an empty user (`redis://:…@host`), `?key=`/`?sig=`/`?signature=` values and a quoted flag value. A log line that the 64 KiB limit cuts in half is now left out instead of classified without its start.
