---
group: Fixed
---
Agent runner: a run's unit sets `SystemCallErrorNumber=EPERM`, so a call its `SystemCallFilter=` refuses (the `@privileged`, `@resources` and `@mount` groups stay denied) fails with EPERM instead of killing the run with SIGSYS. Hermes calls `chown(2)` on files it owns at startup and ignores the refusal, but the default action killed its gateway on the first call, and the runner ended `exit status 70` with nothing in the journal. The unit-launcher suite gains `filtered-calls-are-refused-not-fatal` and the `unit-syscall-kills` mutant. A profile can say it has no tools: `toolsets: {real: no-tools, shadow: no-tools}` (`runner.NoTools`) gives the run no toolset and no server, instead of relying on the runtime ignoring a name it does not know.
