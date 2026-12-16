---
group: Added
---
The module READMEs and `modules/README.md` show each product's official logo with its owner's credit, where the owner's terms or practice allow it; `TRADEMARKS.md` lists every third-party name and logo, and `NOTICE` says the files under `modules/*/logo/` are not under the Apache-2.0 licence. Each `modules/<id>/logo/logo.yml` records the source, the terms and the sha256 of its files, which are the owners' originals byte for byte; the leak scan waives one exact line in each of three of them (numbers in drawing data). New: `make logos-check` (`tools/check_logos.py`, part of `make precheck`) fails on an unlisted or altered logo file, a `logo.yml` missing a field, a logo module absent from `TRADEMARKS.md`, or a README that shows a logo without its credit.
