<!-- SPDX-License-Identifier: Apache-2.0 -->
# Role `access_reads`: code two access roles share

`module_utils/hnx_access.py`: what `sshd -T` says about an account, and the programs no bounded
`sudo` command may be. `break_glass_account` and `scoped_sudo` name this role in their
`meta/main.yml`, so Ansible finds the code with nothing but `roles_path` set. Its one variable, `access_reads_for`, is the
asking role's name, passed by that dependency. It changes nothing; its hooks say so.
