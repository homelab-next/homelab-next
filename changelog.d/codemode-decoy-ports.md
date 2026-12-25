---
group: Fixed
---
- Conformance, `codemode-executor`: `no-network-but-broker` no longer fails by chance. Its UDP decoy now takes the TCP decoy's port number, so it can never have the number the stand-in broker gets in TCP (the two protocols number their ports separately).
