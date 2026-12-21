---
group: Fixed
---
The orchestration conformance kill test no longer races: its targets live 600 s, it waits on explicit conditions with a separate bounded timeout, and teardown always kills them.
