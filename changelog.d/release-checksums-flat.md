---
group: Fixed
---
- Release checksums: `SHA256SUMS` names the files without the build's folders, so `sha256sum -c SHA256SUMS` works beside a download. For 0.2.0, strip them first: `sed -E 's#  (dist|sbom)/#  #' SHA256SUMS | sha256sum -c -`.
