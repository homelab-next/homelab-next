---
group: Fixed
---
ClamAV role: the scanner writes file names raw, so a name with a line break can write a line of the scan's report. Where a name under the scanned paths holds a control or line-breaking character, the report now ends with a warning that says so. No line of the report is changed or removed for it.
