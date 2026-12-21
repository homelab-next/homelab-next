---
group: Added
---
The source-census and velociraptor criteria carry a `cadence` and a `runs_on` (ADR-0049 decision 7), so the per-module criterion runner renders their daily and hourly units and writes `invariants/source-census.daily.json` and `invariants/velociraptor.hourly.json` for the status hub.
