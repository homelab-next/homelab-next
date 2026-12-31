---
summary: The hub gains four guarded writes (dismiss, undo, send an agent, notification settings) behind the Approvals door; all else stays read-only.
summary_of: outline:sha256:cd9d49a3dad71622
build: partly
---
# ADR-0065: The hub gains four guarded writes: dismiss, undo, send an agent, notification settings

- **Status:** accepted (2026-12-24, by the operator)
- **Date:** 2026-12-23
- **Related:** ADR-0013 (the hub, read-only but for the Approvals page), ADR-0017 (the approval
  relay), ADR-0034, ADR-0054, ADR-0061, [status hub guide](../status.md), [broker](../broker.md)
- **Depends-on:** ADR-0013, ADR-0017, ADR-0030
- **Amends:** ADR-0013
- **Amended-by:** ADR-0072

## Context

The hub is read-only. Its one write is `POST /approvals/decide`, the relay of a person's approval
(ADR-0013 decision 1). A person who reads the hub on a phone wants three more things: to take an
item off their list when they have seen it, to send an agent to look at it, and to choose which
kinds of message ring. Each is a write, and a status page that can change things is a target, so
ADR-0013 rejected "a console that can act". This ADR opens that door by a fixed amount and no
further. It amends ADR-0013 decision 1.

Three facts shape it. The hub recomputes every state on each pass and remembers nothing about a
person's view. The hub's user is an approval relay, and the broker refuses a peer that is both a
relay and a caller. Most alerts share one notification topic today, so no switch per kind can work
until the senders are sorted.

One rule stands above every decision below: **a person can always overrule.** No finding, limit or
end date here is enforced against the operator. Where a rule says "never" or "ends after", it says
what the hub does by itself and what a single tap can do. The operator changes any of it as site
data or by the usual operator path, and an end date only shows something again; it never closes,
blocks or decides anything.

## Decision

1. **A closed list of writes.** Besides approve and deny the hub has exactly four writes:
   `POST /item/dismiss`, `POST /item/undo`, `POST /item/dispatch` and `POST /settings/notify`.
   Everything else stays read-only. The list is one constant in one module, and a test fails when a
   route answers a `POST` that is not on it. The four are plain closed forms and need no script, so
   they work from the hub's own pages and from a phone app alike.
2. **One door, reused.** Each write passes the checks of `POST /approvals/decide`, in the same
   order and through the same code, not a copy: the front door, the approver group (a viewer sees
   no buttons), the same-origin check, and a form token bound to item, occurrence and person. Every
   attempt writes one access-log line. A `GET` never acts: a link that names an action opens the
   step and changes nothing until the person taps.
3. **Dismiss is a view setting with an end, never a state.** A dismissal is `{item, occurrence,
   state and value at the time, until, by, at}` and belongs to the person who made it. It takes the
   item off that person's "needs you" list and stops its notifications to them. The item keeps its
   state and colour everywhere else, stands in a "Dismissed" list with Undo, and counts read
   "2 red, 1 dismissed". It makes no alert silence and closes no case.
   - *Three choices:* until it gets worse or comes back (the default), one day, seven days. When a
     dismissal ends the item is on the list again and one tap dismisses it again. Nothing else
     happens at the end.
   - *Worse, for a state:* a later state in the order `ok`, `warn`, `fail`. A source that goes
     `stale` or `unknown` always brings the item back: quiet is red.
   - *Worse, for a value with a limit:* the value has moved away from good by one whole step since
     the dismissal. A step is a quarter of the gap between the warn and the fail limit, or a tenth
     of the limit where there is only one. The step is stored with the dismissal.
   - *No flapping:* a return uses the dismissal up, so one dismissal returns an item at most once.
     A new occurrence starts only after the item has been `ok` for three passes of its source; a
     shorter recovery is the same occurrence.
   - *One store.* Dismissals live in the hub's item store, the same store the hub's planned item
     model uses. There is no second store for the app.
   *Added while building, 2026-12-24, confirmed by the owner 2026-12-25:*
   - A value that is an age has no step: it grows without anything new. Only the state and the time
     end such a dismissal.
   - Two choices instead of three, because the default ends after seven days at most as well.

   *Added while building, 2026-12-24, not yet confirmed by the owner:*
   - `security` may name single alerts (decision 5).

   *Added 2026-12-25, confirmed by the owner the same day:*
   - A dismissed item an agent is on stays off the person's lists until the agent asks for an
     approval, needs their hands or gives up. What they had already seen when they dismissed it does
     not count, so each turn of the agent brings the item back once. Not knowing what became of the
     agent brings nothing back.
4. **Undo** removes one dismissal of the person's own, from the card or from the list. It is the
   only write that deletes, and it deletes only that.
5. **Security alerts follow their own rule.** The Dismiss of decision 3 is not offered for a
   security alert. Ignoring one works like this:
   - An Ignore has a reason and an end, 90 days unless the person picks another. It can be undone
     from a list and renewed before or after it ends.
   - It covers exactly one file (by fingerprint) on one computer. For files that an installer
     unpacks it may cover program, folder and file name, and only when a signed installer wrote
     them.
   - Repeats that an Ignore covers close by themselves and stay in the log.
   - For a new kind of alert an agent looks first and puts a suggestion on the card.
   - No Ignore is offered for sign-ins, access changes and deletions. That list is site data.
   - Closing a case stays the operator's own click.

   *What must be collected first.* A sample of a noisy rule showed no file twice. What returns is the program, and today's event carries neither the file's path nor
   its signature. So a rule per file would silence nothing. Before any Ignore is built the alert
   record must carry: the path, the fingerprint, the signature state and the kind of alert.

   *The way in.* (a) The triage agent files "ignore this" as a proposal, and the person's click on
   the Approvals page is the button. The hub gains no write for it. (b) A fifth write on the hub.
   **This ADR chooses (a).** It reuses the digest, the record and the broker's second judgement,
   and a wrong Ignore hides an attack, which is the kind of step an approval exists for.
6. **Send an agent goes through a second small service.** The process that vouches for approvals
   never starts work.
   - The service has a user of its own and one grant: to submit a job. It is a broker caller, never
     a relay.
   - The browser sends the item, the occurrence and a note of at most 500 characters, nothing else.
     The hub looks up the agent in data (one `agent:` per source) and writes the task from the
     item's own facts. The service refuses an agent that is not in that data.
   - Text from outside (log lines, alert titles, names) goes into the untrusted-data block. The
     person's note stands outside it, marked as theirs.
   - The job's idempotency key comes from item and occurrence, so a second tap returns the first
     job. One open job per item, and at most six jobs an hour from the hub. The cap is site data.
     At the cap the page says "nothing was sent" and why.
   - An item reads "solved" only when its own reading is right again, never because an agent says
     so. The other ends (asks for your approval, needs your hands, gave up or failed) put the item
     back on the list.
   - No agent gets a new right for this. A fix the agent wants comes back as a request to approve.

   *Added 2026-12-27: a card of several readings, and a source that cannot be read.*
   - For such a card the browser sends the card's id and a digest of what it holds, never the
     readings. The hub works the card out again from its own state, and sends nothing when it differs.
   - One press is one job for all of them, with one ledger row each. The idempotency key comes from
     their items and occurrences together, and the hourly cap counts the job once.
   - A source the hub cannot read is an item of its own, named `<source>/_source`.

   *Added 2026-12-27: a second send for the same failure.*
   - When the job has ended and left the item not OK, a person may send again. Not while a request
     of that agent waits for approval, and not while it cannot be read what became of the agent.
   - The request names the run it follows. The hub checks that this job has ended, and the sender
     that its ledger has that run for that item and occurrence.
   - The idempotency key then comes from the item, the occurrence and that run, and the hourly cap
     counts every job. No agent gets a new right.
7. **Notification settings are per person and live on the hub,** because the sender needs them.
   - Each category is off, quiet or loud, and night hours turn loud into quiet.
   - The map from source to category is data. A source without a category fails the views check,
     so nothing is silently never sent. One item has one category.
   - A category set to off shows as off on its section, so a quiet phone is not read as a quiet
     lab.
   - A change of settings sends one loud message that names the change.
   - Three alarms are sent without the hub and have no switch on it: the metrics dead-man, a card
     over its temperature, and mains power lost. They belong to their senders, and the operator
     changes them there.
8. **The grounding record is written where a decision is relayed.** Today the measure of a
   proposal's claims (ADR-0061) is written when the Approvals page is drawn. A decision sent from
   another page would leave no such line. So `POST /approvals/decide` writes the measurement for
   the request and digest it relays, whichever page sent it. A decision without that line fails a
   test. A measurement that could not be made is written as "not measured", never left out.
9. **Order, and the way back.** Each part has one setting that switches it off.

   | Step | Ships alone | Switched off | Stored entries |
   |---|---|---|---|
   | 1. Categories and settings | yes, beside the old topics for a week | every category sends at its default | kept, unread |
   | 2. Send an agent | yes, one agent and one source first | the button is gone; open jobs finish and report | none on the hub |
   | 3. Dismiss and undo | yes, with the item store | every item is on the list again | kept; they end by themselves |
   | 4. Ignore, way (a) | after the four fields are collected | no new proposals of that type | each Ignore stays undoable |

   The old shared topic stays until a week shows that it carried nothing the hub missed.
10. **Threats.** Each line is a test that ships with its part.

    | Threat | What holds | Test |
    |---|---|---|
    | A stolen session | It can dismiss (logged, undone in one tap), send six read-only jobs an hour and change settings (announced loudly). It cannot switch off the three alarms. Approving is no easier than today. | the closed-list test; a settings change sends one message |
    | A link in a message | A `GET` never acts; a `POST` from another origin or without the token is refused. | every write refuses a `GET`, a foreign origin and a missing or foreign token |
    | A hostile text in an item | The page shows it as text. In a task it sits only in the untrusted block. It cannot choose the agent. | an item whose text holds markup and instructions |
    | A second tab | The token names the occurrence, and the job key is item plus occurrence. | two posts give one job; a stale occurrence is refused with "this changed, reload" |
    | An agent that says "solved" | Only the reading decides. | a job that ends "solved" over a red reading leaves the item on the list |
    | A hub that is down | The three alarms do not pass through it. | the three sources have no category and no hub sender |

## Consequences

- The hub is no longer read-only but for one route. It is read-only but for a list of five, and the
  list is tested. Every later write needs an ADR of its own.
- The hub keeps a person's dismissals and settings: state it never had. They need a backup and a
  retention rule, and a hub restored from an old backup shows more items, never fewer.
- A second small service has to be deployed, granted and watched.
- The senders must be sorted into categories before any switch works. That is most of the work.
- Nothing here acts without a tap, and nothing here approves. A tap on "send an agent" is not an
  approval of what the agent proposes.

## Alternatives

- **Keep the hub read-only and put the buttons in another app.** A second place to sign in and a
  second door to guard. Rejected: the Approvals door exists and is tested.
- **Dismiss as a state ("acknowledged").** The hub would show a lab that is fine because someone
  looked away. Rejected.
- **Dismiss for good.** A forgotten item would never return to the list. Not offered at the start;
  it is the operator's to add.
- **An alert silence instead of a dismissal.** It would hide the item from everyone and from the
  record. Rejected.
- **The hub submits the job itself.** The process that vouches for approvals could then start
  work. Rejected: the broker refuses that pair by design.
- **The phone names the agent or writes the task.** Rejected: a tap must not carry a prompt.
- **Settings kept on the phone.** The sender could not read them. Rejected.
- **An Ignore button on the hub, way (b).** One tap less. Rejected for now, for the reason in
  decision 5.

### The page for the operator

*What you will be able to do.* Take an item off your list for a while, and put it back. Send an
agent to look at an item and hear what it found. Choose which kinds of message ring, are quiet or
are off, and set night hours. Approve an agent's "ignore this alert" on the Approvals page.

*What never happens by itself.* Nothing is approved, closed or silenced without your tap. A
dismissed item stays red. An agent's word never turns an item green. Three alarms ring whatever the
settings say. Every limit and end date here is yours to change, and none blocks you.

*Your answers (2026-12-24).* All six questions were answered as advised, and you accepted the
record the same day. The four writes are built. Not built: the ignore of a security alert
(decision 5). A returned dismissal is kept 30 days.

| Question | Answer |
|---|---|
| May the hub serve one page that needs a script? | Yes, the phone app only: one script, kept in the repository, nothing loaded from elsewhere |
| May the hub get four buttons besides approve and deny? | Yes: dismiss, undo, send an agent, notification settings |
| Where is a security alert ignored? | On the Approvals page, as an agent's proposal (decision 5, way a) |
| Does a dismissal end by itself? | Yes, after seven days at most |
| Which alarms have no switch? | Three: the metrics dead-man, a card over its temperature, mains power lost |
| How long does a sign-in last? | Four hours, as today; no second sign-in for high risk |
