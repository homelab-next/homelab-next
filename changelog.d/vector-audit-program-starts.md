---
group: Fixed
---
Module `vector`: only an audit record that starts a program (`execve`/`execveat`, an `EXECVE` part, sudo's `USER_CMD`) is a `process_activity` row. Login, credential, service, netfilter and BPF records no longer are; they keep their `raw_archive`, finding and `authentication` rows.
