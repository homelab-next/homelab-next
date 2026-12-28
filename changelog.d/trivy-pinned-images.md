---
group: Added
---
role `trivy`: a weekly scan of pinned images that no running container uses (short jobs, tools, data images), off by default. `trivy_pinned_refs` (a list) or `trivy_pinned_refs_file` (a list another job keeps) names them by digest; each is read straight from its registry (`trivy image --image-src remote`), one at a time within `trivy_pinned_max_minutes`, and the result is sent to `vulnerability-intake` under `trivy_pinned_host` (`pinned-images`), so that no finding reads as the scanning machine's own. An image that cannot be read is listed in `not_scanned` and fails the job. With `vulnerability-intake`'s textfile, that name's running-kernel gauge is always 0.
