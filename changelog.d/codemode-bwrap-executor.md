---
group: Added
---
Code Mode: `hnx codemode serve --executor bubblewrap` (CM-8b) runs each program in a fresh bubblewrap child inside a systemd scope with limits, and does not start where those cannot be made. It passes the executor contract suite; it is not called an isolation boundary before the probes of CM-13 and CM-14 have run.
