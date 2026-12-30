<!-- SPDX-License-Identifier: Apache-2.0 -->
# memory-files: what is in the memory kept as markdown files

A person runs it over folders of markdown memory (session memory, per-agent notes, instruction
files, skills). It counts entries, finds those that stand in several files, and can mark those a
person should look at. It changes nothing in those folders, and it prints no text of a memory. Off
until a site selects it; no guest, no service, no timer.

```sh
export PYTHONPATH=modules/memory-files/python   # from a checkout with homelabnext installed
python -m hnx_modules.memory_files scan   --config FILE           # rebuilds the index
python -m hnx_modules.memory_files report --config FILE [--json]  # counts and sizes
python -m hnx_modules.memory_files copies --config FILE           # groups of copies, by id
python -m hnx_modules.memory_files screen --config FILE --metrics FILE [--limit N]
python -m hnx_modules.memory_files marks  --config FILE [--json]  # what screen said, by id
```

Exit 0: done. Exit 2: misconfigured, something cannot be read, or a model call failed.

**An entry** is a heading, a list item, a table row, a fenced block, a paragraph or the front matter.
**Copies** are the same text (trailing spaces aside) in two or more files; headings and entries under
20 characters are not compared.

**Configuration** ([example](examples/memory-files.yml)): `state_dir`, optional `key_file` and
`max_file_bytes` (2 MiB), and `sources`, each with `id`, `kind` and `path`:

| `kind` | Reads | Always loaded |
|---|---|---|
| `claude_memory_dir` | every `.md` below `path` | `MEMORY.md` |
| `agent_memory_root` | every `.md` below each folder of `path` | each `MEMORY.md` |
| `files` | the files or patterns in `paths` (not `path`) | all |
| `skills` | `*/SKILL.md` | the front matter |
| `markdown_dir` | what `glob` matches | nothing |

A source may set `loaded` (`always`, `on_demand`, `never`), `exclude`, `managed_by` (deployed copy).

**What it keeps.** The state folder is 0700 and its files 0600, outside everything scanned, or the
run is refused. The index holds ids, hashes, kinds, line ranges, sizes and marks: no text, title or path.
Ids and hashes in any output are keyed with the site's key, made on first use; a new key means new
ids. `report --names` also shows which file each id is (off by default: a name can carry a topic).

**Screen.** It asks the question `memory-entry-fit` once per distinct entry, always loaded and most
copied first: `belongs`, or why not (`procedure`, `copied`, `instruction`). No confident answer is
`person`. A new question version asks again. **Not calibrated: a mark is a hint, nothing acts on it.**
It needs `role_table` (the site's model roles) and `gateway_url` (the gateway that serves them;
`allow_plaintext: true` if it listens without TLS) in the configuration, starts only when both roles
stay inside the site, and follows no redirect. The key is read from `HNX_DECIDE_KEY` or `--key-file`.
`screen` sends at most `calls_per_minute` requests (20) in 60 seconds and waits out an HTTP 429.
A retry the wait wins is not counted as an unanswered ask; only the final try, which gives up, is.

**Where the text goes.** For such a role the gateway runs no prompt check, holds nothing and writes
no text to its usage log (`orchestrator/internal/gateway/call.go`), but when a backend answers with
an error, up to 240 bytes of the backend's own message, which may quote the request, go to the
gateway's log and, for a refused request, its usage record (`upstream.go`, `upstream_error.go`).

**What it does not read.** A link below a scanned folder is not followed. A file that is too large,
binary, not UTF-8 or changing while read is left out and named by id.
