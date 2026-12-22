<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `artex-cc`: assessment scope tools (first part)

A feature module ([module manifest](../../docs/modules.md)): a small MCP server with two
**read-only** tools that say which class a destination is in, per the site's scope file. It installs
on an **isolated** guest under its own user. It blocks nothing and permits nothing: it answers.

## The tools

| Tool | What it does |
|---|---|
| `scope_show` | the three classes (`target`, `trusted`, `excluded`): networks, `aws_account_ids`, note |
| `scope_classify` | one IP or CIDR as `target`, `trusted`, `excluded` or `unscoped` |

`trusted` wins over both other classes. Between `target` and `excluded` the more specific network
wins, a tie is `excluded`. A CIDR whose addresses are not all in one class is refused.

## The scope file

The site writes it to `artex_cc_scope_file` (default `/etc/hnx-artex-cc/scope.yml`), owner root,
group `hnx-artex-cc`, mode 0640. The role does not write it.

```yaml
classes:
  target:
    cidrs: ["<network>/24"]
    range_slice: "<network>/27"   # also a target
    aws_account_ids: ["<12 digits>"]   # quoted strings
  trusted:
    cidrs: ["<network>/27"]
  excluded:
    note: everything else
```

Only `cidrs`, `range_slice` (target or any class), `aws_account_ids` and `note` are read; any other key
is ignored. The file is read once, when the server starts.

## Install and use

- Grant `grants.egress.artex_cc.server: [internet]` for the install only, then run the role.
  Packages come from `files/requirements.txt` with `--require-hashes`.
- Put the scope file in place, then run the health hook. It runs as the service user and fails if
  the file is unreadable, malformed or names no target network.
- There is no service: a stdio server lives as long as its caller. The caller starts it with

```text
sudo -n -u hnx-artex-cc /var/lib/hnx-modules/artex_cc/venv/bin/python \
  /var/lib/hnx-modules/artex_cc/src/hnx_artex_cc.py mcp --scope-file /etc/hnx-artex-cc/scope.yml
```

## Known limits

- stdio only; a network transport is a later change with its own port, unit and access rules.
- The process is not confined beyond its unprivileged user (no unit, so no systemd sandbox).
- The other tools of the design (range, replication and audit actions) are not here.
