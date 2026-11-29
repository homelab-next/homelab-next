---
group: Added
---
Broker role: `broker_remote_peers` gives a peer on another host an SSH login whose only power is a stdio relay (`socat STDIO UNIX-CONNECT:<socket>`) to the broker socket, with every forwarding off. The account has a root-owned home under `broker_remote_home` and the shell `/bin/sh` (a forced command does not run under `nologin`, which every other peer keeps), its key is `restrict,from=...,command=...`, and a `Match User` drop-in is tested with `sshd -t` before sshd is reloaded. An existing hand-made login is adopted without a `usermod` by pointing `broker_remote_home` and `broker_remote_sshd_dropin` at its current paths. The docs' `ssh -L` socket-forward advice is replaced: sshd cannot permit a socket forward without also permitting local TCP forwards.
