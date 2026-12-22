---
group: Fixed
---
examples/private-overlay: the `ssh_args` line in `ansible.cfg` keeps Ansible's connection reuse (`-C -o ControlMaster=auto -o ControlPersist=60s`), which setting it had replaced, so a deploy no longer signs in to each host once per task.
