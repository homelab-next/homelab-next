---
summary: A scheduled sweep gathers evidence per open board card and proposes moves; a person accepts or rejects each; a ledger stops repeat proposals.
summary_of: outline:sha256:6ef7057b1b9b835b
---
# ADR-0062: Sweep the board with evidence and propose, never close

- **Status:** proposed (approved by the operator 2026-12-19; accepted once ADR-0055, which it
  depends on, is accepted): the sweep's code lives in the lab's
  private overlay, because it is lab-specific; ADR-0026 allows a later move of a generic part
  to the public repository. This ADR records the rule: propose with evidence, never close.
- **Date:** 2026-12-18
- **Related:** ADR-0013 (status hub), ADR-0014 (conflict-free writes), ADR-0020 (project
  management), ADR-0046 (repository governance), ADR-0051 (agent runner),
  ADR-0055 (decision questions), `docs/status.md`, `schemas/registers/kanban_item.schema.json`
- **Depends-on:** ADR-0055

## Context

A lab's board is a register file in its private overlay. Cards are added by hand when work
starts. Nothing moves them when the work lands, so open cards pile up: some are finished,
some describe systems that no longer exist, some repeat each other. Readers of the board
(people, and agents that check whether a problem is already known) then act on stale state.

An earlier project-manager agent read the board with tools and filed patches as free text.
It could not be replayed, its evidence was whatever it happened to read, and it ran from a
workstation. Two failure shapes matter. A card closed wrongly hides open work, which is
worse than a card left open. And a proposal that was turned down came back on the next run,
because nothing remembered the answer.

The shape of the evidence is regular: a card names a module, a guest such as
`app-01.example.internal`, a pull request number, a lesson id. Whether a pull request merged,
whether a commit is inside the pinned release, whether a check passes, are facts code can
read. Only one step needs judgement: does this evidence meet the goal the card states?

## Decision

1. **The sweep proposes; it never closes.** A board card changes column only through a
   reviewed change to the register that a person accepted. No sweep run writes the board.
2. **Evidence is gathered by code, read-only.** For each open card the sweep builds a list
   of evidence items, each with an id, a class and one line of text. The classes are
   `observed`, `applied`, `declared`, `pinned`, `merged`, `recorded`, `retired` and `board`.
   Merged changes are read from git history. Dates are recorded with each item and are never
   evidence: no verdict depends on a card's age.
3. **One closed question per card goes to a model, with no tools.** The question is an
   ADR-0055 registry file with five labels (`done_deployed`, `done_in_repo`, `obsolete`,
   `duplicate`, `open`), a bounded input (the card and its evidence list) and
   `fail_direction: closed`. Card and evidence text are data. Its headline measure is the
   false-close rate: cards the gold set keeps open that the model would close.
4. **A label stands only with the evidence class it needs.** `done_deployed` needs an
   `observed` or `applied` item; `done_in_repo` a `merged` item; `obsolete` a `retired`
   item; `duplicate` a `board` candidate. A label without it is reported as unsure and
   proposes nothing. An error, a timeout or a low-confidence answer leaves the card open.
5. **Proposals reach a person as one change request per sweep**, with the evidence per card
   and one accept-or-reject choice per card. Rejecting one card does not block the others.
6. **Every decided proposal is one ledger entry** in the register tree: card, verdict,
   evidence ids, a fingerprint of them, the decision, who decided, when, and a note. The
   ledger is append-only.
7. **A rejected proposal returns only with new evidence.** The sweep proposes a (card,
   verdict) again only when its evidence holds an id the rejected entry did not have.
8. **A person can overrule any finding at any time**, in either direction. An overrule is a
   ledger entry and is remembered like a rejection.
9. **Accepted moves are written by code**, as the smallest edit to the card: the column, a
   close date and a dated result line that names the ledger entry; for a project step, the
   step's status, date and result. The register's own validator runs on the result.
10. **Cards carry a stable key.** A card without a project id gets a short reference that
    never changes, so a proposal and a rejection name the same card after its title is edited.
11. **The sweep runs on a calendar in the lab, as its own user with read-only grants and its
    own gateway key**, and judges a card again only when its evidence changed. A check pages
    when the sweep stops running. It starts as a site-installed timer; if it stays it becomes
    a feature module. Its code lives in the lab's private overlay (lab-specific); ADR-0026
    allows a later move of a generic part.
12. **Requests for new cards use the same path.** An agent that wants a card writes a
    `card-request` note in its own lane; the sweep proposes it as a new card, after checking
    that no card covers it. There is no separate project-manager agent.

Example (synthetic): a card "Deploy the feed reader on `app-01.example.internal`" with a
merged change and a passing check for that service is proposed as done. The same card with
only the merged change is reported as unsure: "merged, not shown deployed".

## Consequences

- The board can be trusted again by its readers, and a person spends minutes per sweep.
- A sweep can be replayed: the same card and evidence give the same input, so a hand-checked
  set of cards measures the model before it is trusted and after every change of wording.
- The sweep is deliberately timid. Cards whose deployment it cannot observe stay open until
  a collector for that evidence exists. Each new collector is maintained code.
- The ledger grows without bound and must stay small per entry.
- Until agents have their own repository identity (ADR-0046), a person or an operator
  session opens the change request from the sweep's output.
- The register gains a card reference field and two close fields that the public card
  schema must learn.

## Alternatives

- **A tool-using agent that reads the board and files patches.** Cheap to deploy on the
  agent runner, but its evidence varies by run, card text can steer it, and it cannot be
  measured against a fixed set.
- **Close cards automatically above a confidence.** A wrong close hides open work; the
  person is the cheaper and safer decider at this volume.
- **Rules only, no model.** Rules find merged changes and retired systems, but cannot tell
  whether they meet the card's stated goal; they would either propose nothing or guess.
- **Approval requests in the broker, one per card.** Binds a decision to a digest, but
  floods the approvals queue and cannot show a diff of the register.
- **Age-based closing or reminders.** Dates would then change state; refused.
- **Move the board into a project tool first (ADR-0020).** The right home in time, but the
  stale cards are a problem today and the evidence rules carry over unchanged.
