<!-- SPDX-License-Identifier: Apache-2.0 -->
# memory-files: what is in the memory kept as markdown files

A person runs it over folders of markdown memory (session memory, per-agent notes, instruction
files, skills). It counts entries, finds those that stand in several files, and can mark those a
person should look at. Only `take-out`, `send` and `put-back` change a file there, and only for an approved
note; only `page` prints text of a memory. Off until a site selects it; no guest, no service, no
timer.

```sh
export PYTHONPATH=modules/memory-files/python   # from a checkout with homelabnext installed
python -m hnx_modules.memory_files scan   --config FILE           # rebuilds the index
python -m hnx_modules.memory_files report --config FILE [--json]  # counts and sizes
python -m hnx_modules.memory_files copies --config FILE           # groups of copies, by id
python -m hnx_modules.memory_files screen --config FILE --metrics FILE [--limit N]
python -m hnx_modules.memory_files marks  --config FILE [--json]  # what screen said, by id
python -m hnx_modules.memory_files page   --config FILE           # request in, entries with text out
python -m hnx_modules.memory_files note   --config FILE --entry ID --reason WORD  # a proposal note
python -m hnx_modules.memory_files take-out --config FILE --note NAME  # removes an approved block
python -m hnx_modules.memory_files send   --config FILE --note NAME  # moves it to another source
python -m hnx_modules.memory_files put-back --config FILE --note NAME  # returns it
python -m hnx_modules.memory_files taken  --config FILE [--json]  # what is out, by id
```

Exit 0: done. Exit 2: misconfigured, something cannot be read, or a model call failed.

**An entry** is a heading, a list item, a table row, a fenced block, a paragraph or the front matter.
**Copies** are the same text (trailing spaces aside) in two or more files; headings and entries under
20 characters are not compared.

**Configuration** ([example](examples/memory-files.yml)): `state_dir`, optional `key_file` and
`max_file_bytes` (2 MiB), `decided_dir` (only for [take-out](docs/take-out.md)), and `sources`, each with `id`, `kind` and `path`:

| `kind` | Reads | Always loaded |
|---|---|---|
| `claude_memory_dir` | every `.md` below `path` | `MEMORY.md` |
| `agent_memory_root` | every `.md` below each folder of `path` | each `MEMORY.md` |
| `files` | the files or patterns in `paths` (not `path`) | all |
| `skills` | `*/SKILL.md` | the front matter |
| `markdown_dir` | what `glob` matches | nothing |

A source may set `loaded` (`always`, `on_demand`, `never`), `exclude`, `managed_by` (deployed copy).

**Take out** ([detail](docs/take-out.md)). An approved note removes a block; its text goes to a
private store and `put-back` returns it. `send` moves it to a source with `receives`. A person runs each.

**What it keeps.** The state folder is 0700 and its files 0600, outside everything scanned, or the
run is refused. The index holds ids, hashes, kinds, line ranges, sizes and marks: no text, title or path. The store
of taken-out blocks (`taken/`) holds their text and is not rebuilt by a scan.
Ids and hashes in any output are keyed with the site's key, made on first use; a new key means new
ids. `report --names` also shows which file each id is (off by default: a name can carry a topic).

**Screen** ([detail](docs/screen.md)). A model inside the site says of each entry `belongs`, why
not, or `person`. **Not calibrated: a mark is a hint, nothing acts on it.**

**Page** ([detail](docs/page.md)). `{"want": "marked"}` or `"all"` on standard input gives one JSON
document with those entries and their text. It writes nothing. As the forced command of one SSH key
of the folders' owner (`~/.ssh/authorized_keys`, one line):

```text
restrict,command="/opt/example/venv/bin/python -B -P -m hnx_modules.memory_files page --config /home/example/.config/memory-files/config.yml" ssh-ed25519 <public key of the hub's host> memory-page
```

**What it does not read.** A link below a scanned folder is not followed. A file that is too large,
binary, not UTF-8 or changing while read is left out and named by id.
