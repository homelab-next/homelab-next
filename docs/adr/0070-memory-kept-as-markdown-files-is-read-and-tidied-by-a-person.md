---
summary: A feature module copied in part from AMNESIA reads memory kept as markdown files; it only marks, and a person approves every take-out.
summary_of: outline:sha256:ec54f181f1eddf27
build: partly
build_done: 9
build_total: 13
---
# ADR-0070: Memory kept as markdown files is read and tidied by a person

- **Status:** accepted (by the operator, 2026-12-31)
- **Date:** 2026-12-29
- **Related:** ADR-0017, ADR-0044, ADR-0055, ADR-0061, ADR-0065, [Agent profiles](../agent.md)
  ("Agent memory (M-09)"), [Broker](../broker.md), [the decide package](../decide.md),
  [LLM gateway](../llm-gateway.md), [modules](../modules.md)
- **Depends-on:** ADR-0050

## Context

This project keeps structured memory: keyed entries in a store, with a log, sources and review.
Agents and sessions also keep memory as markdown files: memory folders, note folders, instruction
files and skills. Nothing here reads or tidies those files. ADR-0050 leaves interactive operator
sessions out of its scope.

AMNESIA is a sibling project (Apache-2.0) that works on such files. It splits them into blocks,
finds copies, screens them, and can take a block out and put it back. It also has a prompt router,
an HTTP server, a web page, a classifier engine and a hold queue of its own. This project already
does those jobs.

The operator has ruled that the memory pass only suggests: nothing corrects or retires an entry by
itself. The same rule applies to files. The operator has said this work may start. The right to
read a real memory folder has not been given.

## Decision

Items marked **(recommended)** are proposals. The operator has not decided them. Accepting this
record accepts them, unless the operator changes them first. Accepting it gives no right to read
a folder.

1. **The shape.** A feature module of its own, `memory-files`. A person runs it, outside the
   agents' reach. It is optional and can be removed. The agent package does not import it: it may
   read several profiles' notes, which M-09 forbids to agents.
2. **Copy, do not depend (recommended).** Copy only the files we need: the block splitter, the
   source kinds, the index, take-out and put-back, and later the tracing files. Keep their tests
   and use AMNESIA's made-up memory tree as a fixture. No package dependency. `NOTICE` names
   AMNESIA and commit `35622c2` and says the files are changed. It gets that wording in step 2,
   with the first copied file.
3. **Nothing is built twice (recommended).** These parts of AMNESIA are not taken:

   | Not taken | What does the job here |
   |---|---|
   | Prompt router | the LLM gateway: roles, fallbacks, locality, budgets, the prompt check |
   | HTTP server and web page | the status hub |
   | Classifier engine, spec format, decision log | `homelabnext.decide`: the screen is one registered question |
   | Hold queue | the hub's Approvals page |
   | Scoping (load a block on some models only) | left out for now; the store already withholds by label |
   | Automatic quarantine at write time | nothing: it is not built |

4. **What it is not.** It is not a second router, queue or engine. It never reads or writes the
   structured memory store. It does not change what the broker allows on memory: the broker
   carries a note and a decision, never an edit.
5. **The index holds no text.** It keeps a hash, a position and a size. A screen reads the file
   when it needs the words. A hash that leaves the index is keyed with a per-site key. The store
   of taken-out blocks must hold text, to put them back. State files have mode 0600 and sit on
   local disk, outside every scanned folder.
6. **What may be read (recommended).**
   - A session's own memory folder: only after the operator's word, read-only, run by that
     session's own user. Step 5 adds the only writes.
   - The broker's memory lane (one folder of notes per profile): a later step with its own word.
   - Session logs are not read. This is decided again at step 7.
   - A file that a deploy writes is never changed. A take-out names its source instead.
7. **The screen only marks.** A result is a suggestion on a block. It changes no file. The model
   role it asks stays inside the site. No confident answer means a person looks.
8. **Taking a block out.**
   - A scan or a person picks a block. The module files a proposal note through the broker
     (`proposal.file`). It holds ids, the keyed hash, the kind, the size, the number of copies,
     the reason and the answers every proposal carries. It holds no text.
   - A person reads the block on the review screen and approves or denies on the Approvals page.
   - `take-out --note NAME` checks that the note is approved, that no hold names it, that the
     block still has that hash and that no deploy writes the file. Then it removes the block,
     keeps its text and neighbours, and files a completion note.
   - **(recommended)** A person runs that command by hand. A unit, running as the folder's owner
     and acting only on approved notes, may do it after the operator has seen one go through.
9. **Putting a block back.** It goes the same way, with `put-back --note NAME`. The block returns
   between its old neighbours, or at the end of its section. New wording is a new proposal. If an
   old copy grows back, the screen says so. It is not removed again without a new approval.
10. **What never happens.** Each of these has a test.
    - No memory text in a log, a note, an event, a metric or a card. Text shows only on the
      review screen, to a signed-in person.
    - No take-out without a decided, approved note.
    - No automatic removal at write time. No enforce mode exists in the copied code.
    - No write over a file that changed since it was read.

### The page on the hub (proposed, not decided by the operator)

These points come from the design of the page. They extend decisions 3, 5, 8 and 10.

11. **How the hub gets the text (recommended).** The hub asks the folder's machine when the page
    opens, over one SSH forced command of the folder's user: the command `page`, which writes
    nothing. A small helper on the hub, with a user of its own, holds the key. So the module gets
    one key and the hub one service. The hub holds the text in memory only, writes it to no file
    or log, and shows it to the approver group only. That is a new right.
12. **Keep (recommended)** is the deny of that entry's proposal note, so it is remembered and needs
    no new kind of record. The scan files no second note for the same keyed hash.
13. **Later steps (recommended), each on its own:** ticking single entries (now decision 14); and "send to": another
    agent on the same machine, a draft for a runbook or a lesson, or only some models. The last
    changes decision 3, which is changed first.

14. **The page proposes in one press (recommended).** A person ticks entries and presses "Take out"
    or "Send to". That files one proposal note about all of them, at once. It does not approve:
    approval stays on the Approvals page, and `take-out` or `send` is run by hand. This replaces
    filing a note ahead for every marked entry, which would fill Approvals. The hub holds and
    forwards no text: it passes ids to the helper of decision 11, which asks the folder's machine
    for the note's data, writes the note and files it (`proposal.file`, its only broker right, off
    by default). `POST /memory/pick` joins the hub's closed list of writes by this decision.

The screen's evaluation samples would hold judged text in clear. For this question that folder is
local, mode 0700, and never shipped.

### Status of the build (2026-12-31)

One pull request per step; step 4 has three, step 10 two. Each is useful alone. Steps 1 to 5 are the small release; steps 6 to 10
are growth. "Operator" marks what a step needs from the operator first.

| Step | State | What shows it works | Operator |
|---|---|---|---|
| 1. This record | Not built: proposed | the record's checks pass | accepts it |
| 2. Blocks and index, read-only; a command prints counts and copies by id | Built: [module memory-files](../../modules/memory-files/README.md); one real folder read on a site since 2026-12-29 | tests on the made-up tree; no output line holds its text | the right to read one folder |
| 3. The screen as one `decide` question, in draft | Built: question `memory-entry-fit`, commands `screen` and `marks`; run once on that folder, no entry changed | its eval on 65 invented entries (2026-12-29, `main-reasoner`): 63 right, all 13 `instruction` found, 2 false marks; shown as not calibrated | |
| 4a. The command `page`: a request in, entries and their text out | Built: [page](../../modules/memory-files/docs/page.md); in use on a site | tests on the made-up tree; the text is on standard output only; nothing is written | |
| 4b. The helper on the hub that asks over SSH, off by default | Built: [the memory reader](../status.md#the-memory-reader); tests with a stand-in for `ssh`; in use on a site | only the hub's user is answered; no file or log holds text | the key and its right |
| 4c. The page on the hub, read-only | Built: [the memory page](../status.md#the-memory-page), off unless its socket is named; switched on at one site, read only | tests with invented notes; text only for the approver group | the drawing, then the switch |
| 5. Take out and put back | Built: [take-out](../../modules/memory-files/docs/take-out.md), commands `note`, `take-out`, `put-back`, `taken`; notes are printed, not filed; no real folder | tests on the made-up tree: refused without an approved note; put back restores byte for byte | the first approval, and who runs it |
| 6. The broker's memory lane as a second source | Not built | refuses to run as an agent's user | the right to read it |
| 7. Tracing a block to where it came from | Not built | tracing tests on made-up logs | may session logs be read, and kept how long |
| 8. Calibration from real decisions; the question goes live only past its bar | Not built | a passed eval report | |
| 9. Send to another source on the same machine | Built: [take-out](../../modules/memory-files/docs/take-out.md#send), command `send` and `note --send-to`; notes are printed, not filed; no real folder | tests on the made-up tree: refused without an approved note; the text is never missing from both files; put back restores both byte for byte | which sources may receive, and the first approval |
| 10a. Propose picked entries (module and reader) | Built: [the `note` request](../../modules/memory-files/docs/page.md#the-note-request) and [the reader's `propose`](../status.md#the-memory-reader), off by default; tests with a stand-in for `ssh` and a test broker; not switched on | refused unless the answer is for exactly the ids asked; no file or log holds text | the broker's caller entry, then the switch |
| 10b. Ticks and buttons on the page | Built: [picking on the memory page](../status.md#the-memory-page), off unless `status_hub_memory_pick`; not switched on anywhere | tests from the tick to the proposal, the take-out and back, with a stand-in for `ssh` and for the broker | the switch |

## Consequences

- **Easier:** a person can see which blocks are copied or doubtful, and remove one with a way back.
- **Harder:** the copied files get upstream fixes only by hand. `NOTICE` names the commit to
  compare with, and the copied tests keep running.
- A block that a run needed can be taken out. Until it is put back, sessions run without it, and
  nothing measures that loss.
- Until step 8 the screen is not calibrated. It can waste a person's time. It cannot change memory.
- The store of taken-out blocks holds text. Backups and other copies of a file are not reached.
- We maintain one module, one question with its gold set, and one hub page.

## Alternatives

- **Depend on the AMNESIA package.** It brings a second router, server, engine and queue. A git
  address cannot be hash-pinned like our other dependencies. Our changes would need a fork.
- **Put it in the agent library.** It reads several profiles' notes, which M-09 forbids there.
- **Give the job to the memory pass.** The pass has no tools and reaches one profile only
  (ADR-0050).
- **Use AMNESIA's router to pick a model by the prompt.** It can fall back from a local model to a
  cloud one, which the gateway refuses for agent roles. Picking a role by a question, if wanted,
  is a `decide` question and another record.
- **Block or remove at write time.** A wrong judgement would change memory with nobody looking.
  The store's refusal of credential shapes stays as it is.
