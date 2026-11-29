---
group: Fixed
---
Vendor apt signing keys (wazuh_agent, trivy, tailscale_node): a served key file with an extra primary key carrying a designated revoker no longer passes the fingerprint pin. All five vendor-key roles now require the `pub:` record count to equal the fingerprints read, and install a keyring exported from only the pinned fingerprints rather than the downloaded file.
