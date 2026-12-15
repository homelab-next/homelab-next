---
group: Fixed
---
**Breaking for overlay sites that set `trivy_repository` or `trivy_key_fingerprints`:** role `trivy` installs the vendor's release `.deb`, pinned by sha256, instead of a version from the vendor's apt repository. That repository keeps only its newest build, so each Trivy release left the pin without an installation candidate and a new guest's baseline failed. The version moves to `0.77.0`; it moves together with `trivy_checksums_release` and `trivy_checksums`, and `trivy_release_url` can name a mirror. The old apt source and its key are removed from hosts that have them.
