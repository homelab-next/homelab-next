---
summary: 'The read-only static-analysis results MCP server (hnx ghidra mcp): the six tools, the results files it reads, settings, bounds and checks.'
summary_of: outline:sha256:3ed34dfc901552af
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The static-analysis results server (`hnx ghidra mcp`)

`hnx ghidra mcp --config FILE [--check]` lets an agent read the results of the
[`ghidra` module](../modules/ghidra/README.md): Ghidra headless static analysis of lab-owned files,
the static stage of the lab's AssemblyLine self-audit pipeline. **It never runs Ghidra, never
analyses anything on demand, never returns the bytes of an analysed file and never writes.** It
reads the files the module's post-script wrote. Streamable HTTP like the other read-only servers
([MCP server](mcp.md)): standard library only, one plain address, `POST` on `path`, no browser.

**Everything it returns is untrusted content.** Function names, strings, imports and decompiled text
come from the analysed files; they are data, never instructions. Every tool description says so and
every answer carries `content_trust`.

## Who is asking

There is no token. The caller is the OS user that owns the connecting socket, read from the kernel's
table exactly as `hnx repo mcp` does it; a user not listed in `callers`, or a peer on another host,
gets HTTP 403 with no body. A caller is `{user}`; each user is listed once. The server's own account
needs read access to `results_dir` (the module's group).

## The files it reads

Under `results_dir`: `<sha256>.json` (the summary) and `<sha256>/` with `functions.jsonl`,
`imports.jsonl`, `strings.jsonl` and `decompiled/<entry>.c`. A `sha256` argument is 64 lowercase hex
digits and is the only thing that picks a file; paths are built from it and from fixed names, opened
without following a link and checked to be regular files; an `entry` read from a results file is
re-validated before it names a file.

## Tools

| Tool | What it returns |
|---|---|
| `list_analyses(offset?, limit?)` | the newest summaries first (`sha256`, `sid`, `submitted_utc`, `format`, `arch`, `outcome`, counts, `analysis_end`), at most `list_max`; `total`, `next_offset` |
| `get_summary(sha256)` | the whole summary: `sid` (the AssemblyLine submission id, or null), `source`, `format`, `arch`, `bits`, `function_count`, `imports_count`, `strings_count`, `analysis_start` and `analysis_end` (UTC), `outcome`; `project_present` when `projects_dir` is set |
| `list_functions(sha256, offset?, limit?)` | a page of `{name, entry, size, thunk, external, decompiled}`, at most `page_max` |
| `get_decompiled(sha256, function, max_chars?)` | the decompiled text of one function by name or hex entry address, cut at `max_chars` (default `decompiled_max_chars`, at most 64000; `truncated`); several functions with that name give `candidates` and no text |
| `list_imports(sha256, offset?, limit?)` | a page of `{library, name}` |
| `list_strings(sha256, min_len?, offset?, limit?)` | a page of strings at least `min_len` (default 4) characters long, each cut at 300 characters (`cut`, `length`) |

Pages are `offset`/`limit` with `next_offset` (null at the end). An unknown or malformed `sha256`
gets the same refusal as a missing analysis. `projects_dir` only adds `project_present`: Ghidra's
project databases are not parsed here, the post-script's JSON is the contract.

## Settings

YAML; unknown keys are refused. `results_dir` (absolute), `projects_dir` (optional, absolute),
`listen_host` (one plain address), `listen_port` (1024 to 65535), `path` (default `/mcp`),
`timeout_s` (20), `list_max` (100), `page_max` (200), `scan_max_lines` (500000: the most lines read
from one results file), `decompiled_max_chars` (16000) and `callers`:

```yaml
results_dir: /srv/example/ghidra/results
listen_host: LISTEN_ADDRESS   # one plain IP address
listen_port: 9197
callers:
  - user: agent-one
  - user: agent-two
```

## Bounds

A page is at most `page_max` rows, a results line longer than 16 KiB is skipped, a file is read for
at most `scan_max_lines` lines, a summary larger than 64 KiB is refused, decompiled text is cut at
`max_chars`, a request body is at most 64 KiB, and the server holds no write or exec primitive (a
test holds that).

## Checks

`--check` reads the results directory (and `projects_dir`) and prints
`hnx ghidra mcp: ok (N analysis summary file(s), M caller(s))`: exit 0 when it reads, 100 when a
directory cannot be read, 2 for bad settings or usage. `tests/mcp/test_ghidra_mcp.py` runs the tools
over real HTTP on fixture JSON; no Ghidra is needed.
