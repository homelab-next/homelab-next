---
group: Fixed
---
ClamAV role: a file with a line break or another control character in its name can no longer write a line of the scan's report. The name is shown with `?` for such characters, a find that names no file scanned is marked `not verified`, and a report that could not be checked is kept aside as `clamscan.log.unchecked`.
