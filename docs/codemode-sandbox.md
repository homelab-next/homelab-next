---
summary: The sandbox trial of Code Mode (CM-7), with bubblewrap and gVisor measured, what each holds of ADR-0031 decision 5, and why bubblewrap comes first.
summary_of: outline:sha256:36336b9965f02d0c
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Code Mode: the sandbox trial (CM-7)

[ADR-0031](adr/0031-code-mode-through-the-broker.md) decision 5 says what the sandbox of a run must hold and leaves the
first executor to a trial. This page is that trial: what was measured, what was not, and the choice.

**The choice: [bubblewrap](https://github.com/containers/bubblewrap) first, inside a systemd scope that sets the limits.**
[gVisor](https://gvisor.dev/) stays the exchange behind the same contract (`codemode-executor`, CM-4), for the case that a
break-out probe ([CM-13 and CM-14](codemode.md#phase-2-hardening)) gets through bubblewrap, or that a kernel bug is the risk
that counts most.

## What was measured

A throwaway virtual machine (4 vCPU, 8 GiB, Debian 13, Linux 6.12, no network), itself inside a virtual machine: read the
ratios between the rows, not the absolute times. Four harmless programs, no attempt to break out. gVisor `runsc` release
20261224.0 ran as `runsc do` with `--rootless --ignore-cgroups`, bubblewrap 0.12.0 with `--unshare-all`, a read-only root and a
tmpfs `/tmp`. For the broker row both shared the host's network (`--network=host`, `--share-net`), because the stand-in broker
listened on a local TCP port.

| Median of 20 to 30 runs | no sandbox | bubblewrap | gVisor |
|---|---|---|---|
| A Python program that prints one word, new sandbox each time | 13 ms | 20 ms | 138 ms |
| 100,000 system calls | 49 ms | 52 ms | 1007 ms |
| 500 calls to a stand-in broker that takes 1 ms each | 670 ms | 698 ms | 866 ms |

A TypeScript program can call the broker as if the call were synchronous: a worker holds the connection, the program waits
with `Atomics.wait` (20 calls in 42 ms on Node 20). So the synchronous stubs do not rule out a TypeScript executor; it still
needs its own prelude.

## What each holds of decision 5

| Requirement | bubblewrap | gVisor |
|---|---|---|
| No credentials, read-only root, tmpfs only, no root user, no capabilities | by its options | by the container's settings |
| CPU, memory and process limits | **not by itself**: the systemd scope around it | by the container's settings |
| Time and output limits | the executor | the executor |
| Reaches the broker only | planned: no network, one Unix socket handed in; not tried | the same, and it must be allowed to open a host socket (`--host-uds`); not tried |
| A fresh process per run from a small pool | not measured (CM-8b) | not measured (CM-8b) |
| System calls | reach the host's kernel; a seccomp filter is the caller's to give | answered by gVisor's own kernel |

These rows are read from each program's documented options; the trial ran neither with limits nor with the one socket. That they
hold against a program that tries to get out is not shown here either; the probes are for that.

## Why bubblewrap first

The first role with Code Mode is read-only and mostly waits for the broker (CM-9). A run then costs little either way, but a cold
start of 20 ms allows a small pool where 138 ms asks for a larger, mostly idle one. What gVisor gives in return is real: a bug
in the host's kernel is not directly in reach of the program. bubblewrap's own documentation says that it is a tool to build a
sandbox with, not a finished one with a security policy, so the options, the filter and the scope are part of the executor and of
its tests.

## Not measured

- **The cost of a run from a warm pool.** `runsc do` starts anew each time; a fair comparison needs both behind a supervisor. That
  is part of CM-8b, and it may change the choice.
- **OpenShell**, the other name in decision 5. It is a whole platform for agents (a gateway, sandboxes on Docker, Podman or
  virtualization, its own policies, telemetry on by default), not a program an executor starts for each run. It was left out for that
  reason, not because it failed.
