---
group: Changed
---
agent-runtime-hermes: an install compiles the release's Python files once, into the release's `pycache/`, and a session no longer compiles the runtime again every time. The audit holds the compiled files to a digest in the release's record. The runner body changed, so the next converge installs a new release.
