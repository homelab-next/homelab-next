---
summary: Two more guarded hub writes, each off until set, save the owner's answer to a written question and ask to close one security alert with a reason.
summary_of: outline:sha256:2dd7789a9f8e6d16
build: partly
---
# ADR-0072: The hub takes an answer and asks to close one alert

- **Status:** accepted (decisions 1 to 8; part 1 accepted by the owner 2026-12-31; part 2 accepted
  and built, off until a site sets it up)
- **Date:** 2026-12-31
- **Related:** ADR-0013 (the hub), ADR-0017 (the broker), ADR-0054 (the risk gate), ADR-0070 (the
  sixth write), [status hub guide](../status.md) ("The closed list of writes and their door",
  "Send an agent", "Questions for the owner"), [broker](../broker.md) ("Exec handlers", "Handlers
  and their users", "What the site adds" under `case.open`)
- **Depends-on:** ADR-0013, ADR-0017, ADR-0065
- **Amends:** ADR-0065

## Context

The hub can say that something waits for its owner. With the questions register (`questions.yml`,
read only, by the hub's module `status.questions`) it can also say what is asked and which
answers there are. The owner still has to answer somewhere else. The same holds for a security
alert that is plainly over: it has no Dismiss (ADR-0065 decision 5), and closing it means signing
in to the case manager.

Both wishes are writes. `homelabnext/status/door.py` says that a route added to `WRITES` needs a
record of its own. This is that record, one for both. The owner has accepted both; each stays off
until a site switches it on. It amends ADR-0065 decision 1 (the closed list).

**What the code does today, and where the plan did not fit it.**

- `door.WRITES` holds six routes, not five: ADR-0070 added `/memory/pick`. The list grows to eight.
- `Attempt.form` refuses a field that comes twice. Several picked options are therefore one field.
- `Attempt.refuse` answers one plain sentence. A `409` cannot carry the new text of a question, so
  the page reads the question again and shows it.
- A form token is at most 30 minutes old and its key is new at each start of the hub
  (`door.TOKEN_TTL_S`, `Door.item_token`). An old form is `403` "reload", not `409`.
- The server cannot see a press and hold. That is the page's work. What the server adds is in
  decision 4.
- The read-only account for files (`hnx-status-reader --record NAME=FILE`) prints one plain file of
  at most 4 MiB. It cannot read a table. So the hub also writes one file made from the table.
- The person store is already copied each night (`status_hub`, "Schedule the copy of the hub's
  state"), through SQLite only while the item store is on. That condition gains the answers.
- The sender (`homelabnext/status/sender.py`) has one user and one grant by ADR-0065 decision 6. It
  does not get a second grant. Closing gets a small service of its own, built the same way.
- The hub's security alerts are items of a metrics source that the site marks `security`
  (`dismiss.security`). The public tree has no source whose items are alerts of the case manager.
  Part 2 needs one, and each item must carry the product's alert id.
- The case manager records the account that changed an alert, never a person
  (`cases_mcp._decided_by`). "Under the owner's name" can only mean a note and the broker's record.
- The adapter closes an alert without a resolution today (`IrisCases.dismiss`,
  `close_untouched`). The handler of part 2 is the first code that sets one.

As in ADR-0065, a person can always overrule: every limit below is site data.

## Decision

1. **Two more writes, each off until set.** `POST /question/answer` and `POST /alert/close` join
   `door.WRITES`. Each has its own setting, and a hub without it answers `405` as for any `POST`.
   The test of the closed list names eight routes.

### Part 1: an answer to a question

2. **The form and the order of checks.** The fields are `token`, `question`, `digest`, `options`,
   `text` and `mode`, in a body of at most 16 KiB.
   - First the door, unchanged (`Attempt.form`): host guard, front door and approver group,
     canonical username, same origin, form type, length, exactly these fields, each once.
   - Then the values (`400`): `question` is an id; `mode` is `answer`, `done` or `explain`;
     `options` is a list of positions, joined by commas, never a label; `text` has at most 1000
     characters and no control character but a line break. A `decide` question takes exactly one
     option; `tell` takes options, text or both; `do` takes `done`; `explain` takes no option.
   - Then the token (`403`), then whether what the person saw still holds (`409`), then the
     limits (`429`), then the write. A refusal writes nothing but its access-log line.
3. **The digest is of everything the person saw.** The hub makes it, never the browser: a sha256
   over the question as the reader parsed it (every shown field, the options in order with their
   "hard to undo" mark, the state) and the numbers of the answers already recorded for it. The
   token is `Door.item_token(route, question, digest, person)`. At the press the hub reads the
   register and the table again. Another digest is `409`: the wording changed, somebody answered
   in another tab, or the same request came twice. A question that could be read only in part, or
   that is `done` or `withdrawn`, gets no token. The same answer from the same person a second
   time, as a browser may send it, answers "already recorded" and writes nothing.
4. **An option marked hard to undo.** An option is hard to undo unless the register plainly says
   `hard_to_undo: false`, as the reader has it. For such an option:
   - the app asks for press and hold, as Approve does (0.9 s); the website shows a second page
     that names the option, as "Send an agent" has its confirm step;
   - the hub sends one loud message that names the question and the option, whatever the settings
     say, written in the same transaction as the answer and marked told only after it went, as a
     change of settings is (`messages.announce`). It never holds the typed text;
   - the answer is not picked up for 10 minutes, counted from when that message went and not at all
     before it has, so the owner can change it. The wait is site data.
   - A hub whose messages are not on takes no such option, because nobody would be told of it: the
     page shows it, it cannot be picked, the write refuses it, and a `decide` question whose options
     are all hard to undo gets no form.
   - Amended 2027-01-01, by the owner: a site may take such an option without messages
     (`--answers-hard-without-messages`, off by default). The second page stays, and the ten minutes
     count from the answer.
5. **The table.** `question_answers` is one more table in the person store
   (`homelabnext/status/person_store.py`), the file that holds settings and dismissals.
   - *Append-only.* A row is `{seq, at, by, question, digest, mode, options, hard, text, then}`.
     `options` are the labels the hub copied from the register, and `then` is the register's state
     at the time. Triggers refuse every update and delete. The hub's process is the only writer.
   - *A change before pick-up* is a second row. The latest row is the answer and the earlier ones
     stay. *After pick-up* the form has only the text box, and its row is a message to the lab, not
     a new answer. A different choice then is a new question.
   - *Limits.* 20 rows per question and 200 a day per person, then `429` and nothing is written.
   - *Retention.* The hub deletes no row. Removing old rows is the operator's own step.
   - *Export.* The file is in the nightly copy, through SQLite whenever answers are on.
6. **Reading and pick-up.** The hub's process writes one file, `answers.json`, made anew from the
   table after each row and at start: per question that is `open` or `picked_up`, the latest row in
   full, the numbers of the earlier ones and any messages. If it would pass 4 MiB, the oldest are
   left out and the file says how many. Each entry says `changed` when the question is no longer
   as it was when the answer was given, or cannot be read: the file is made anew in the collector's
   pass too, and a changed answer is not acted on. The lab reads it as one more named record of the
   read-only file account. Nothing on the hub's machine is written by the reader.
   - *Exactly once.* Pick-up is a change of the register, not of the hub: the entry gets
     `state: picked_up`, the owner's words unchanged and `answer_seq`. That change is pushed before
     anything is done. A second reader finds the number there, or its push is refused, and stops.
   - *Shown.* Recorded (a row), Picked up (the register names that row), Finished (`done` with one
     plain sentence). An answer nobody picked up for 4 hours says so. Nothing else happens then.
7. **What an answer allows.** A picked option is the owner's yes to what that option says happens,
   and to nothing more. Typed text answers that question only. It is shown as text, kept as a
   string, never put into a command, and never counts as a yes to something else. If it asks for
   something else, the lab files a new question. `explain` asks for a better question and is not
   a no. Before acting, the lab checks that the question's facts still hold.
8. **An answer is not an approval.** The hub's new right is to write this one table and its file.
   It gets no right to the repository, the broker, a shell or an agent. The route never calls the
   broker, and nothing in `homelabnext/broker/` reads the table. A step that needs an approval
   still comes as a request on the Approvals page, whatever was answered.

### Part 2: close one security alert with a reason

9. **The way.** `POST /alert/close` takes `token`, `item`, `occurrence`, `reason` and `note` (at
   most 500 characters) through the same door, with press and hold in the app and a confirm page on
   the website. The hub hands `{item, occurrence, person, reason, note}` to a small service with a
   user of its own, on a socket that answers the hub's user alone. That service looks up the alert
   id in the hub's own state, never in the form, and asks the broker for one action, `alert.close`.
   It is a caller with this one grant, never a relay. The hub holds no key of the case manager.
10. **The action and its handler.** `alert.close` is an exec action, tier `write`, with a handler
    user and a case-manager account of their own. The handler reads the alert again and then makes
    one write: status Closed, the resolution, a note "Closed from the hub by PERSON: REASON" with
    the owner's note, and the reason in the alert's context. It has no other call.
    - *Not a broker approval.* The action runs without one. The broker trusts this service for "a
      person pressed", as it trusts the sender. The risk gate, where on, judges it like any action,
      and holds it while the emergency switch is set.
    - *Which alerts.* Only alerts of the customers that the handler's settings list, with an open
      status and in no case. An alert in a case is closed with its case, by the owner's own click.
    - *Changed in between.* The service sends a digest of what the person saw (id, title, status,
      severity, number of changes). Another digest is `changed`, an alert already closed is
      `already-closed`, and neither writes. The product has no condition on a write, so the
      handler reads right before it writes, and a change in that instant can be lost.
    - *Twice.* The idempotency key is the alert and that digest. At most 30 an hour, site data.
11. **Reasons and resolutions.** The handler finds each resolution by name and refuses when the
    product has no such name.

    | Reason on the hub | Resolution in the case manager |
    |---|---|
    | Harmless | Legitimate |
    | Our own test | True Positive Without Impact |
    | Repaired | True Positive Without Impact |

    "False Positive" is not used: none of the three says that the rule is wrong, and a wrong rule
    is tuned by a proposal. Real harm belongs in a case, not under this button.
12. **What is recorded, and the way back.** The hub's access log and the service's ledger name the
    person. The broker's audit record names the service as actor and the person, alert and reason
    as params. The case manager's history names the closing account, and only the note names the
    person. Each close sends one message that names the alert. Reopening is done in the case
    manager by a person signed in there. The hub has no reopen. Closing silences nothing: the same
    finding tomorrow is a new alert. A hub whose messages are not on still closes, because a closed
    alert can be opened again in the case manager, and the message about it is marked told only once
    a pass with messages on has sent it.
13. **The closing account, and its key.** DFIR-IRIS has no right "close only". The account gets
    `alerts_read` and `alerts_write`, no other permission, and no access to cases. Unlike the
    account of `case.open` it must see the security alerts, so a customer of its own cannot fence
    it in. With a leaked key somebody could read every alert of those customers, edit, close and
    reopen them, and merge or escalate them. They could not delete an alert. *Corrected 2027-01-01:*
    this record said they could not read a case either. They can, in part. Merging an alert into a
    case of the same customer writes into that case and answers with the case's own fields, its
    description among them; the list of similar alerts names related cases; escalating makes a new
    case. The product checks only the customer for these (2.4.29, `alerts_merge_route`). What limits
    it: the key is in the handler's root-only file alone; the product writes each change into the
    alert's history under that account; a daily check compares that history with the broker's audit
    and turns red on a change no `alert.close` explains.
14. **Off, and off again.**

    | Part | On | Switched off | What stays |
    |---|---|---|---|
    | Answers | one setting of the hub, with the person store | the setting: no form, no token, `405` | the rows, still copied each night |
    | Closing | the service's socket, the grant and the key | stop the service (`405`, no button); for good, remove the grant and disable the account | closed alerts stay closed |
15. **Threats.** Each line is a test that ships with its part.

    | Threat | What holds | Test |
    |---|---|---|
    | A stolen session answers | Only options the lab wrote; a hard one rings at once and waits 10 minutes; every row names the person; approvals are no easier. | a hard answer sends one message and is not served as due before the wait |
    | A stolen session closes | One alert a press, at most 30 an hour, each with a message; nothing is deleted or silenced. | the cap refuses the next one; each close has its message |
    | A link in a message | A `GET` never acts; a foreign origin or a missing token is refused. | both routes refuse a `GET`, a foreign origin, a missing and a foreign token |
    | A question edited after it was read | The digest. | a changed word, option or mark is `409` and writes no row |
    | Two tabs | The digest holds the answers already recorded. | the second tab is `409`; the same post twice writes one row |
    | A replayed request | The same, and the alert's digest. | a replay writes nothing and closes nothing |
    | Hostile text in a question or an answer | Shown as text; a string in the file; no command, no broker call. | text with markup, shell and YAML signs, and hidden characters comes back unchanged and starts nothing |
    | An answer picked up twice | `answer_seq` in the register, pushed first. | a second pick-up of that number does nothing |
    | An answer nobody picks up | It says so after 4 hours and stays. | an old row reads "not picked up yet"; nothing is sent |
    | A leaked key of the closing account | Decision 13. | the account has two permissions and no case access; a change without an audit record turns the check red |

## Consequences

- The hub's closed list has eight routes. The hub keeps answers, which need the nightly copy.
- An answer acts only when the lab picks it up. A hub that is down delays answers and loses none.
- A second small service, a handler user and an account in the case manager have to be deployed,
  granted and watched. A source that lists single alerts with their ids has to exist first.
- The build touches files that only the owner merges: `workflows/broker.manifest.json` (the
  action, its handler document, the service's caller and grant) and the decision table and policy
  under `examples/broker/risk/`. No change is expected under `homelabnext/broker/` or
  `schemas/broker/`: `alert.close` is an ordinary exec action and needs no new risk class. New
  beside them: `workflows/handlers/alert-close.sh` with its handler document.

**Open question for the owner.** ADR-0065 offers no Ignore for sign-ins, access changes and
deletions. May such alerts be closed from the phone? Recommended: **yes**. Closing ends one alert,
rings once and silences nothing later, and Ignore stays barred for them. A "no" also needs the
alert's kind in the alert record, which is not collected yet.

## Alternatives

- **Answer in a chat only.** No new right. Rejected: answers are lost between sessions, and the
  hub goes on saying "waits for you".
- **The hub writes the answer into the register.** It would need a right to the repository.
- **The lab writes "picked up" into the hub.** A second writer on the hub. The register has it.
- **The reader account reads the table.** It would open a database that another process writes.
- **The hub holds a key of the case manager.** The key can edit, merge and escalate. Rejected.
- **The sender gets a second grant.** One service that can start agents and close alerts.
- **`alert.close` needs an approval that the same press relays.** Two services would have to fail
  instead of one. Not chosen for now: the press would approve a request nobody saw as a request.
  It is the owner's to ask for.
- **A reopen button on the hub.** A third write, for a rare step that the case manager has.

### The page for the owner

*What you will be able to do.* Answer a written question from the phone: pick an option, type a
few words, or say that the question is not clear. Close one security alert with one of three
reasons.

*What still cannot happen.* An answer approves nothing: a request still waits for your Approve.
Your typed words never become a command. Closing deletes nothing, hides no later alert and closes
no case. Each part is off until you say yes, and one setting switches it off again.

*The worst case.* Somebody with your signed-in phone picks a harmful option of an open question:
it rings at once, waits 10 minutes and carries your name. Or they close alerts: each rings, at most
30 an hour, and each can be reopened. If the closing account's key leaked, alerts could be read and
edited, not deleted. *Corrected 2027-01-01:* with that key somebody could also add an alert to a case
of the same customer and read that case's description. The button cannot do this, and the daily check
turns red on it.

| Question | Recommended |
|---|---|
| May the hub save your answers to questions? | Yes |
| May the hub ask to close one security alert with a reason? | Yes |
| May alerts about sign-ins, access changes and deletions be closed there too? | Yes |
