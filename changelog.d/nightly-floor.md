---
group: Fixed
---
- The nightly floor run (Python 3.11, `test` extra only) is green again: a `tests/<suite>/__init__.py` put `tests/` on
  `sys.path`, so `tests/mcp` answered `import mcp`, and tests that need `ansible` now skip there instead of failing on the
  repository's own `ansible/` directory.
- Dependabot's security updates for the context and speech images resolve with the images' Python and PyTorch index.
