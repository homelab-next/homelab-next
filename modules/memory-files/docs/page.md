<!-- SPDX-License-Identifier: Apache-2.0 -->
# `page`: entries and their text, for one request

The one command of [memory-files](../README.md) that prints the text of memory. It is made to be
the forced command of one SSH key, so that a status hub can ask for a page of entries. The hub has
[a page](../../../docs/status.md#the-memory-page) for such an answer, off by default; the helper that
would ask over SSH is not built, and the operator has not decided to switch it on
([ADR-0070](../../../docs/adr/0070-memory-kept-as-markdown-files-is-read-and-tidied-by-a-person.md)).

```sh
echo '{"want": "marked"}' | python -m hnx_modules.memory_files page --config FILE
```

**Request.** One JSON object on standard input, at most 4096 bytes. For entries it has the one key `want`
(the other request is [`note`](#the-note-request)):

| `want` | Entries |
|---|---|
| `marked` | those the screen marked other than `belongs` |
| `all` | every entry: headings and entries under 20 characters are none |
| `taken-out` | those [taken out](take-out.md), from the store, each with `taken` (since, note; `sent_to` if sent) |

**Answer.** One line of JSON on standard output, in ASCII: other characters, control and unseen
ones included, are JSON escapes. Its form is
[`schemas/status/memory_page.schema.json`](../../../schemas/status/memory_page.schema.json)
([example](../../../schemas/status/examples/memory_page.two-entries.json)).

- The same words in several files are one entry with several `places`.
- The order is that of `marks`; entries not yet asked about stand just before `belongs`.
- The text is read from the files at that moment. An entry that no file holds as it was scanned is
  left out and counted in `changed`: run `scan` again. A link put in a file's place is not followed.
- The answer is at most `page_max_bytes` (configuration, 2 MiB, at least 4096). Entries that do not
  fit are left out from the end and counted in `cut`.

- The answer for `all` has `targets` when entries can be sent somewhere: each source with `receives`
  whose file is read, with `always_loaded` of that file and `from`, the sources it receives from.

**It writes nothing**: no state, key, folder or log. A store left mid-write by a killed run is
refused until `take-out`, `send` or `put-back` has run again. It needs the index of an earlier `scan` and a
state folder that is private.

**Refusals** exit 2, print nothing on standard output and one fixed line on standard error: the
request is not one that is taken, the configuration cannot be used, the index or the state folder
cannot be used, or `failed` with the kind of error.

## The `note` request

For entries a person picked: the data of one [take-out or send note](take-out.md) about all of them.

```json
{"want": "note", "action": "take-out", "entries": ["0123456789abcdef"]}
{"want": "note", "action": "send", "to": "notes", "entries": ["0123456789abcdef"]}
```

`entries` are 1 to 50 different ids; `to` is the source id of a target, for `send` only. The answer is
`{"want": "note", "data": {...}}`, the `memory_take_out` or `memory_send` data of the note with the
reason `picked`, or `{"want": "note", "refused": CODE}`. Both exit 0
([`memory_note.schema.json`](../../../schemas/status/memory_note.schema.json)). It holds ids and
positions: no text and no file name.

| `refused` | Why |
|---|---|
| `changed` | an entry is not there as the page showed it: run `scan` again |
| `at_source` | a deploy writes it |
| `not_received` | the target does not take from there |
| `front_matter` | front matter is not sent |
| `already_there` | it stands in the target file only |
| `other` | any other refusal |

One refused entry refuses the whole request.

## The forced command

One line in `~/.ssh/authorized_keys` of the user who owns the folders, on their machine:

```text
restrict,command="/opt/example/venv/bin/python -B -P -m hnx_modules.memory_files page --config /home/example/.config/memory-files/config.yml" ssh-ed25519 <public key of the hub's host> memory-page
```

`homelabnext` and `modules/memory-files/python` must be importable by that Python (a `.pth` file in
the environment does it). `-B` writes no byte code and `-P` keeps the current folder out of the
import path. `restrict` turns off forwarding and a terminal. Whatever command the client sends is
not run, and `page` reads no variable of the client. Keep `PermitUserEnvironment` off and accept no
`PYTHON*` variable in `sshd_config`.

Whoever holds that key can read every entry of the configured sources. Keep it where only the
asking service can read it.
