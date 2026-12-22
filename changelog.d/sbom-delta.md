---
group: Added
---
role `trivy`: after each scan, the packages that are new, gone or at another version since the last one are written to the journal as `sbom-delta {json}` lines, per host and container image (the first run is the baseline; what a scan could not cover is never reported gone).
