---
group: Added
---
prometheus: `prometheus_scrape_exclude` (and `hnx registry generate --scrape-exclude ROW`) leaves a service row out of the scrape when the program this site runs has no metrics path. Alerts on that row's own metrics cannot fire then; an up/down probe of the row is not touched. A name that is no scraped row is refused.
