---
group: Fixed
---
`prometheus`: `SliceMemoryThrottled` also needs the slice to have waited for memory (pressure over 1% of five minutes); reclaimed file cache alone no longer raises it.
