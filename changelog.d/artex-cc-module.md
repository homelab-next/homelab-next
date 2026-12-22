artex-cc: first ship as `modules/artex_cc` — two read-only MCP scope tools (`scope_show`,
`scope_classify`) under a dedicated system user with a pinned fastmcp + PyYAML venv and a
hardened systemd unit (stdio transport). Lands modular from day one so a future
replacement is a sibling `modules/<name>/` and an overlay flip, not a package rename.
