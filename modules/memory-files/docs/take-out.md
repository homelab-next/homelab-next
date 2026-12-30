<!-- SPDX-License-Identifier: Apache-2.0 -->
# `take-out`, `send` and `put-back`

Part of [memory-files](../README.md)
([ADR-0070](../../../docs/adr/0070-memory-kept-as-markdown-files-is-read-and-tidied-by-a-person.md),
decisions 8 to 10 and 13). They are the only commands that change a file of a source, and only for a note a
person approved. A person runs them by hand: no unit, no timer, nothing is filed.

```sh
python -m hnx_modules.memory_files note     --config FILE --entry ID [--entry ID] --reason WORD [--all]
python -m hnx_modules.memory_files take-out --config FILE --note NAME
python -m hnx_modules.memory_files put-back --config FILE --note NAME
python -m hnx_modules.memory_files note     --config FILE --put-back NAME --reason WORD
python -m hnx_modules.memory_files taken    --config FILE [--json]
```

## The note

`note` prints `{note, body, slug}` for the broker's [`proposal.file`](../../../docs/broker.md):
for each entry its id (the keyed hash), kind, size, number of copies and each place (source id, file
id, block id, lines), the reason, and the three answers every proposal carries
(`deletes_existing: yes`, the others `no`). No text and no file name.

With several copies one stays: one loaded at every start, else the first by the order of the
sources. If a deploy's copy is loaded at every start, that is the one, and every other copy goes.
The note says which rule chose. `--all` takes every copy. A place of a source with `managed_by` is
listed as "not taken out here, change it at its source"; an entry with no other place gets no note.

## The approval

`decided_dir` in the configuration names a folder outside every source:

| Path | Holds |
|---|---|
| `approved/NAME` | the approved note |
| `denied/NAME` | a denied note; it wins over `approved/` |
| `holds` | the names of held notes, one a line. The file must exist, empty when nothing is held |

The folder, its two folders, the note and `holds` must belong to the user who runs the command and
be writable by nobody else; otherwise it exits 2. **Whoever can write there can approve.** The
folders above `decided_dir` are not checked.

The note must have the exact form: its data (front matter) and its lines (body) are what this code
writes from that data.

**What the module cannot tell.** It holds no signature and no digest from the approval. So it
cannot tell who approved a note, or whether anybody did: it trusts the folder. A note changed in
both its data and its lines, before it is first used, passes if the places still hold the entry.
After the first use a changed note is refused. A hold that is not in `holds` is not seen.

## A take-out, in order

1. The note: a plain name, approved, not denied, no hold, exact form.
2. A lock, so that no second run goes beside this one.
3. Every place of every entry: still in its source, still that keyed hash, no `managed_by`, a plain
   file (no link, no second name) of the user's, and the copy that stays still there. Taking the
   block out must not join the entries around it. **One failure and no file changes.**
4. Text, neighbours, mode, owner and position go into the store, on disk.
5. Each file in turn: a new file beside it with its mode and owner, one more look that the old one
   is byte for byte what was checked, then a rename over it.
6. The store says "out", and a completion note is printed (ids only). `scan` again.

**Stopped half way** (killed, power cut): each file is the old one or the finished one, and the
text is in the store. Run the same command again: it finds which files are done and finishes the
rest. `taken` says "stopped half way" until then. A file that changed in between is left alone,
exit 2; files done before it stay done.

## Put back

`put-back --note NAME` takes the same note, or an approved note made with `note --put-back NAME`.
It returns the stored text only: a note with other words is refused, and new wording is a new
proposal. A block goes to its old position (byte for byte the old file when nothing else changed
it), else next to its old neighbours, else to the end of its section, else to the end of the file.
If approving the completion note moves the take-out note out of `approved/`, use a
`note --put-back` note. A block that stands there again is not put twice. A take-out note whose blocks were put back cannot
take them out again.

## Send

`send` moves entries from one source to a file of another one on the same machine: one approved
note, one command. A source takes entries only if it says so:

```yaml
  - id: notes
    kind: markdown_dir
    path: /home/example/notes
    receives: {file: inbox.md, from: [session, agents]}
```

`file` is below `path` (kind `files`: one of its `paths`, with no wildcard), is a file the source
reads, and must exist: it is never created. `managed_by` with `receives`, or an unknown or own id
in `from`, is a configuration error.

```sh
python -m hnx_modules.memory_files note --config FILE --entry ID [--entry ID] --send-to notes --reason WORD
python -m hnx_modules.memory_files send --config FILE --note NAME
```

**The note** is refused for an entry that stands in a source not named in `from` (the target file
itself aside), for front matter, for an entry that only deployed copies hold, and for one that
only the target holds. Every copy outside the target goes, since one that stayed would defeat the
send; only deployed copies are left, and are listed. `--all` changes nothing. The note names the
target by source id and file id, says whether that file is loaded at every start and how many
characters it gains, and answers `deletes_existing`, `modifies_access` (another reader gets the
text) and `affects_other_systems` with yes.

**In order:** all checks of a take-out; the target too (a plain file of the user's, the size limit
after the insert, each entry at its end reading as the same entry and joining nothing); the store,
on disk; **the target**; then the old files. The text is never missing from both. A target that
holds an entry already gets nothing added, and the command says so.

**Stopped half way:** before the target is written, only the store has a new row. Between the
target and the old files, the text stands in both. Run `send` again: it finishes, and the entry
stands in the target once. `put-back` also works then.

**Put back** of a send returns the old files first, then removes the copy in the target, only if
this send added it and it still reads the same there, after the same entry. A copy that was
changed or moved, or has other words before it now, stays; the command names it by id, and the
text then stands in both places. A separate note (`note --put-back`) answers yes three times and
must be made after the send.

`taken` and the *Taken out* tab say "sent to SOURCE". The copy in the target does not count as
grown back.

## What is out

`taken` lists ids, places, since when and by which note, and says **IT GREW BACK** when a file
holds the entry more often than it was left with. Nothing is done about it. The hub's *Taken out*
tab shows the same with the text (`page`, `want: taken-out`).

## The store

`<state_dir>/taken/store.sqlite`, folder 0700, file 0600. It holds the **text** of what is out,
until it is put back. A scan does not rebuild it: losing it loses the way back.

## Limits

- A writer that changes a file in the microseconds between the last look and the rename loses that
  change. So does one that holds the file open and writes to it later.
- Extended attributes and access lists of a changed file are not kept.
- A run killed while writing can leave `.memory-files-<file id>.tmp` beside the file, a copy of the
  file's new content. The next run that writes that file replaces and removes it.
- Backups, version control and other copies of a file are not reached.
