---
group: Fixed
---
`tools/leak_scan.py` no longer takes an X25519 age recipient (`age1` and 58 characters, a public key) for a credential, so an overlay's `.sops.yaml` can hold real recipients. Only a token whose checksum proves it is one passes. The rule for age private keys, shared with agent memory, now also finds post-quantum identities (`AGE-SECRET-` + `KEY-PQ-1...`) and lowercase ones, which it missed.
