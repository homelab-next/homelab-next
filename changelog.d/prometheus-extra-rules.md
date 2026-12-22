prometheus: `prometheus_extra_rule_files` (default empty) loads a site's own alert rule files. Each is checked with `promtool
check rules`, installed beside `rules.yml`, named under `rule_files:` and removed again when the site drops it.
