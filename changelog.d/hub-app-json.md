---
group: Added
---
Status hub: the signed-in pages as data for a phone app (docs/status.md, "The hub's data for the phone app"). `GET /app/home.json`, `/app/reading.json?source=&item=`, `/app/requests.json`, `/app/request.json?request=` and `/app/brief.json` say what the home page, a reading's page, the Approvals page and the daily brief say, from the same functions; the pages themselves are unchanged. `/app` is withheld (front door, access-logged); a figure that could not be read is `null` with the reason, never `0`; the list of requests carries no proposal text, and only a person who may decide gets a request's form token. Five draft schemas in `schemas/status` (`app_*.schema.json`). No page, script or new write comes with it.
