---
group: Added
---
`hnx pins check --root DIR` refuses `:latest` and a missing digest in a site's own compose specs, with a dated allow list. The end-of-life criterion also reads the pin-freshness report (`tools/pin_freshness.py report --json`, `platform/pin_freshness` 1.0) and could not measure without a current one. A service drill restores with the digest that wrote the dump and then with the current pin where one is given and differs; a dump with no recorded digest is `not-proven` and an image that cannot be pulled is `image-gone` (ADR-0042 decision 10).
