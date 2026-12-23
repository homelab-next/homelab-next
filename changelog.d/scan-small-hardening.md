---
group: Fixed
---
- The exec runner holds a `{prompt}` argument in the usage and toolsets argument lists to the rule
  of the main list: it must follow `--`.
- The agent-runner conformance suite's shared working directory is sticky (mode 1777).
- `tools/schema_check.py` and `tools/product_name_lint.py` refuse a repeated YAML mapping key, and
  `tools/caddy_lint.py` reports one in a YAML proxy configuration. A repeated key in
  `tools/product_names.yml` had hidden one `moved` entry; it is restored.
