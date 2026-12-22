modules/source-census: a source that is still learning is judged by its own rhythm (seen in 3 separate
hours, silent past the floor and past a multiple of its cadence), not by a fixed 24 hours, so a
report written in one burst is no longer flagged. New `source_census_event_driven` for sources that
arrive only on events. The evidence lists every flagged source and only counts the learning ones, and
the runner keeps 4000 characters of evidence. criteria_runner: an empty reader SSH group no longer
fails the user task
(also in lab_checks and lake_mcp).
