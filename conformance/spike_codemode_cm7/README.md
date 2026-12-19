# CM-7 sandbox spike (throwaway)

Measures a gVisor (`runsc`) executor for Code Mode against a hardened-unit baseline, for the
decision in `docs/codemode.md` (CM-7). This branch is never merged.

What is here: `runsc_executor.py` (the gVisor adapter), `systemd_executor.py` (the baseline, and a
no-root `unshare` arm), `slot_core.py` (the warm slot, shared), `sandbox_server.py` (runs inside
the sandbox), `measure.py` (the 18 checks, then the numbers).

## Run it by hand on a Debian 13 guest (hnx-staging)

1. Install runsc from the release pinned in `.github/workflows/spike-codemode-cm7.yml`
   (`GVISOR_VERSION`, `GVISOR_SHA256`): download `gvisor.tar.zstd` from
   `storage.googleapis.com/gvisor/releases/release/<version>/x86_64/`, check both sums,
   `apt install zstd python3`, then `tar --zstd -xf` it into `/opt/gvisor-<version>`.
2. Check out this branch, make a venv with the test extras (`pip install -e ".[test]"`).
3. As root, from the repository root:

   ```
   sudo env PATH="$PATH" PYTHONPATH="$PWD" python -m conformance.spike_codemode_cm7.measure \
     --runsc /opt/gvisor-<version>/runsc --out results.json
   ```

   Options: `--arms none,gvisor,systemd,unshare`, `--cold-n 20 --warm-n 200 --ops-n 5000`,
   `--skip-conformance`. An arm the machine cannot run is recorded as unavailable with the reason.
4. Read `results.json`: every number has its unit and sample size; `machine` holds uname, CPU,
   kernel, systemd and the runsc version and sha256.

Needs: root, `/usr/bin/python3`, systemd for the `systemd` arm. gVisor's default platform needs
no KVM. The sandbox's Python is the host's `/usr/bin/python3` (read-only bind of `/usr`).

Not measured here: real handler latency (needs the real broker, CM-8), OpenShell (not tried).
