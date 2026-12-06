---
group: Added
---
status hub: a site can point a credentialed poll at an https edge endpoint with its own CA bundle (`status_hub_collector_ca_file`), or opt a source into plain http by id (`status_hub_plaintext_sources`, `hnx status collect --allow-plaintext-source`) when the row is module-contributed; `allow_plaintext` is accepted on the builtin and product mappings; `hnx status ingest` can serve TLS with client certificates (`--tls-cert/--tls-key/--client-ca`) and refuses a non-loopback bind without TLS or `--plain-http`.
