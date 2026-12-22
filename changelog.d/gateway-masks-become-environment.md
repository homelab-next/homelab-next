---
group: Fixed
---
The credential list (gateway and `homelabnext.credential_mask`) also masks what a sudo or audit log line shows of a rollout task's `environment:`: the assignments after the become marker, as one value, and a hex run that holds the marker. The value of a shell assignment to an upper-case name ending in `PW`, `PWD`, `_KEY`, `_SPEC` or `_LOGINS` is masked too. Left as they are: `PWD` and `OLDPWD`; empty values, `{{ ... }}` and the list's kept words; double-quoted or unquoted values that start with what a shell expands or a template fills in; and a cut value in plain quotes. `docs/gateway.md` lists every exception.
