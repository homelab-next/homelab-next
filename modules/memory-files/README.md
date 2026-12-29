<!-- SPDX-License-Identifier: Apache-2.0 -->
# memory-files: what is in the memory kept as markdown files

A person runs it over folders of markdown memory (session memory, per-agent notes, instruction
files, skills). It says how many entries there are, of which kind, and which stand in several files.
It changes nothing in those folders, and it prints no text of a memory. Off until a site selects it;
no guest, no service, no timer.

```sh
export PYTHONPATH=modules/memory-files/python   # from a checkout with homelabnext installed
python -m hnx_modules.memory_files scan   --config FILE           # rebuilds the index
python -m hnx_modules.memory_files report --config FILE [--json]  # counts and sizes
python -m hnx_modules.memory_files copies --config FILE           # groups of copies, by id
```

Exit 0: done. Exit 2: misconfigured, or something cannot be read.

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

A source may set `loaded` (`always`, `on_demand`, `never`), `exclude`, and `managed_by` for a
deployed copy.

**What it keeps.** The state folder is 0700 and its files 0600, outside everything scanned, or the
run is refused. The index holds ids, hashes, kinds, line ranges and sizes: no text, title or path.
Ids and hashes in any output are keyed with the site's key, made on first use; a new key means new
ids. `report --names` also shows which file each id is (off by default: a name can carry a topic).

**What it does not read.** A link below a scanned folder is not followed. A file that is too large,
binary, not UTF-8 or changing while read is left out and named by id.
