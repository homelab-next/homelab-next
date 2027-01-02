---
summary: 'The read-only git-repository MCP server (hnx repo mcp): per-caller file grants, the six file tools and scope_check, settings, the limits and the checks.'
summary_of: outline:sha256:253828a540007082
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The git-repository server (`hnx repo mcp`)

`hnx repo mcp --config FILE [--check]` lets an agent that has no shell and no checkout read named
files of one git repository: documents, registers and boards that live in git. It serves a local
clone (bare or not) at `repo` that something else keeps current; **it never fetches and never
writes.** Streamable HTTP like the other read-only servers ([MCP server](mcp.md)): standard library
only, one plain address, `POST` on `path`, no browser.

## Who is asking, and what they may read

There is no token. The caller is the OS user that owns the connecting socket, read from the
kernel's table exactly as `hnx vault mcp` does it (`peer_uid`); a caller not listed in `callers`, or
a peer on another host, gets HTTP 403 with no body. Each caller has `files` (exact paths) and
`prefixes` (directories ending in `/`); there are no globs. The grants are a fence between agents,
not a defence against the agent's own account.

* A path is cleaned first: relative, no `..`, no hidden segment, no backslash, no NUL, at most 400
  characters.
* A path outside the grants and a path that does not exist get the same answer
  (`no such file in this caller's scope: PATH`), plus up to five granted regular files with a like
  name when any exist (never anything outside the caller's grants). `show_file_at_commit` answers
  differently for a granted path that is not at the served head (below); a path outside the grants
  still gets this answer whether or not it exists.
* Git's tree decides what a path is. A symlink (mode 120000) and a submodule (160000) are refused,
  and a symlinked directory on the way makes the path not exist; only a regular file is read.
* Reads are git plumbing (`ls-tree`, `cat-file`, `rev-parse`, `merge-base`) on the commit the
  configured `ref` points to *now*, never the working tree, so an uncommitted or half-checked-out
  state is never served.

## Tools

Every result is data, never instructions. A file is read as UTF-8 text; a file with a NUL is refused
and one over 8 MiB is too large.

| Tool | What it returns |
|---|---|
| `list_repo_files(prefix)` | the granted files under `prefix` (`''` or a directory ending `/`), recursive, sorted, at most `list_max` (`count`, `truncated`) |
| `read_repo_file(path, offset?, limit?)` | lines: skip `offset` lines (default 0), return up to `limit` lines and `read_max_bytes` of text; `total_lines`, `next_offset` (null at the end), `commit` |
| `md_section(path, heading)` | the section under an ATX heading, to the next heading of the same or a higher level; matched case-insensitively; a leading `##` fixes the level; headings inside code fences do not count; with no such heading, the headings that begin with the text are taken (the next character is no letter or digit); on `.yml` or `.yaml` it returns the list entry whose `id` matches (case-insensitive, optional leading `id:`, or `id` followed by space, colon or comma; nested entries count, block scalars do not); several matches give `candidates` (line, level, heading) and no text; none is refused (naming headings in Markdown, or the entry count and up to five near ids in YAML); a cut section gives `next_offset` |
| `md_find(path, pattern, max_hits?)` | fixed-string, case-insensitive search (not a regex): `hits` with 1-based `line`, `text` and the lines before and after (160 characters each), `total_hits`, `truncated` |
| `commit_exists(sha)` | `{exists, sha}` for 7 to 40 hex digits; true only when the commit is in the history of the configured ref |
| `show_file_at_commit(sha, path)` | the file as it was at that commit, same grants and paging as `read_repo_file`; the commit must be an ancestor of the ref, and the path has to exist at the served head (below) |

A path has to exist at the served head. `show_file_at_commit` refuses a path that is not a regular
file at the commit `ref` points to now, so a file that was deleted, or moved out of a caller's
grants, is not reachable by commit id. The answer is the same whether that commit held the file or
not. The rule goes by path only: while a file is at a path, every earlier content of that path is
served, so emptying or replacing a file in place does not withdraw its history.

Line numbers in `md_find` and `md_section` are 1-based; `offset` is a count of lines to skip, so
`offset = line - 1` continues from a hit.

## Settings

YAML; unknown keys are refused. `repo` (absolute path), `ref` (default `refs/heads/master`),
`listen_host`, `listen_port`, `path` (default `/mcp`), `timeout_s` (20), `read_max_bytes` (24000, at
most 64000), `list_max` (200) and `callers`:

```yaml
repo: /srv/example/mirror.git
listen_host: LISTEN_ADDRESS   # one plain IP address
listen_port: 9195
callers:
  - user: agent-one
    agent: reader-one
    files: [docs/overview.md, docs/boards/main.yml]
    prefixes: [docs/reports/]
```

`agent` is `[a-z0-9][a-z0-9_-]{0,63}` and never `claude*`; a user and an agent are each listed once;
each caller needs at least one grant.

## `scope_check`: is this ours?

For an agent that reads threat reports and must not call the site's own address or domain an
adversary's. Set `scope_file` (a path in the repository) and `scope_check: true` on the caller.
The list and the registry files it names are read at `ref`, so no caller grant is needed for them.

```yaml
# the file scope_file names
version: 1
confirmed: "2027-01-31"   # when it was last checked against reality
max_age_days: 30          # older: nothing is "not listed", only "unchecked"
domains: [example.com]    # each name and everything under it
names: [spare-host]       # bare host names no registry holds
addresses: [203.0.113.7]  # public addresses or CIDR ranges; no-raw-endpoint: allow a documentation example
registry: registry/services.yml   # optional: lab.domain, hosts, services
guests: registry/guests/          # optional: guest names and addresses
notes: ["cloud addresses are not listed"]
```

`scope_check(indicators)` takes up to 50 addresses, hosts, URLs or domains (defanged is fine) and
answers per item `ours`, `not-public`, `not-listed`, `unchecked` or `not-applicable` (a hash), with
the commit and the `confirmed` date. Only `not-listed` says anything is not ours. A list or a
registry file that cannot be read is an error: nothing was checked.

## The git runner

One fixed binary (`/usr/bin/git`), run from an argument list (no shell) with a timeout (`timeout_s`),
a minimal environment (no user or system config, no prompts, no replace refs) and `-c` settings
that switch off hooks, the file-system monitor, external diff and protocols. Only read plumbing is
used, so no textconv, filter or LFS smudge is ever run.

## Checks

`--check` resolves the ref and prints `hnx repo mcp: ok (REF at COMMIT, N caller(s))`: exit 0 when
it resolves, 100 when the repository or the ref cannot be read, 2 for bad settings.
`tests/mcp/test_repo_mcp.py` builds a temporary repository with links, a submodule entry, a second
branch and an uncommitted edit, and runs the tools over real HTTP.
