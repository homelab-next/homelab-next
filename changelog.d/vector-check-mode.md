---
group: Fixed
---
Module `vector`: `--check` no longer fails on the configuration ("Source ... vector.yaml.candidate not found"). It shows how the rendered `vector.yaml` differs from the live one (with `--diff`), writes nothing and skips validation and the copy. A real run is unchanged.
