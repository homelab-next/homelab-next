---
group: Fixed
---
Roles `wazuh_agent` and `nvidia_container_toolkit` under `--check`: the signing-key fetch, check and install is skipped in check mode, as `tailscale_node` already did (the scratch GnuPG home is never made there, so the key listing failed resolving its `path` and every baseline `--check` failed on that task). A real run is unchanged. A static test now requires every role that makes a scratch GnuPG home to keep it out of check mode.
