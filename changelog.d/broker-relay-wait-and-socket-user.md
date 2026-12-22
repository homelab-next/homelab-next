---
group: Fixed
---
Broker role: the remote peers' forced relay is `socat -t <broker_remote_relay_wait_s> STDIO UNIX-CONNECT:<socket>` (default 600 s). The client half-closes after its request, and `socat`'s own 0.5 s then dropped the answer of any slower action although it had run. `broker_link` gains `broker_link_socket_user`: the one local user that may open the link's socket (mode 0600, directory 0755), for a caller that cannot join a group.
