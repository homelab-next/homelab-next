# github-audit

The organization's GitHub audit log into the lake table `soc.github_audit`. A timer pulls it every
15 minutes; the lake writer commits it. **Switched off** until `github_audit_enabled: true`.

How it works, what is stored, the token and the roll-out: [`docs/github-audit.md`](../../docs/github-audit.md).
