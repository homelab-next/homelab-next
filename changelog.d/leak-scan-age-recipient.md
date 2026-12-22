---
group: Fixed
---
`tools/leak_scan.py` no longer takes an age recipient (a public key) for a credential, so an overlay's `.sops.yaml` can hold real recipients. Only a token whose checksum proves it is one passes; a random token, an altered recipient and every private identity are still hits.
