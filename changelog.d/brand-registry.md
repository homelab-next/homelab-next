---
group: Added
---
the repository now generates its own logo, banner and social card: `make brand` (a new `brand` extra) writes the mark, favicon, banner, social card and icon files under `docs/brand/` from the small settings file `docs/brand/brand.yml`, with the text turned into paths from vendored OFL fonts so the output is byte for byte the same on every run; the README opens with the theme-aware banner.
