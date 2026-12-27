---
group: Added
---
broker: `case.open` has a handler: a metrics alert becomes one alert in the case store. The handler asks the metrics service whether the alert fires, answers `already-open` while the one it opened is open, and needs an account of its own there. Pack `alert-case` (D05) asks for it when a critical alert starts; a site binds it. For the alerts a site lists in `self_ending` (default none) the same action closes the one it opened once it has stopped firing and no other account has touched it (pack `alert-case-follow-up`, D06), and can wait a set time before it opens one (`wait_minutes`, default 0). `python -m homelabnext.case_open count` says from the metrics service's history what a list and a wait would have done.
