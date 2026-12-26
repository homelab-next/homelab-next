---
group: Added
---
Property tests of the redirect handlers, `tlp.read` and the event id with Hypothesis (a test dependency only; ten times the examples at night), and one path containment function, `homelabnext/_paths.py`, in place of the private helpers, with shared vectors the Go tests read (ADR-0048 step 8). The module loader, a status source's `file` and a gateway spec's `controller` paths now refuse an absolute path.
