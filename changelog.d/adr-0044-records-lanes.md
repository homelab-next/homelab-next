---
group: Added
---

- The broker carries the records lifecycle (ADR-0044 step 4; manifest 1.14, request 1.3). Lanes of
  `kind: records` write the whole records tree (an inbox lane may also take a
  `completion-request`); a request names the approved note it carries out in
  `related`; holds, `requires.approved_record` and `requires.deconflicted` refuse at submit,
  approve and run. Nothing changes for a manifest without a records lane, except: a filed note
  with an `imported` block is now refused (`lane-imported-set`), params that are no text (a lone
  surrogate, also in the action or target name) are a refusal instead of an internal error, a lane
  write nested deeper than 100 levels is refused, and the refusal of an unknown request field
  lists `related`.
- A person decides records through an approval relay (ADR-0044 step 5, without the page): read the
  inbox, approve, deny or complete a note, place or release a hold, raise or resolve a recall.
  `hnx records decide` needs `--break-glass` on a tree a broker serves.
- `hnx records decide`: the sidecar is written before the note, a cut-off `complete` can be run
  again, and the broker's start settles what a killed move left behind.
- The lab's broker end-to-end scenario and the walkthrough in `docs/broker.md` run the example
  as it is, records lanes and all: a restart without an approved note is refused, an agent cannot
  approve one, a person does through the relay. `docs/broker.md` says who can no longer read the
  records tree.
- A records directory the reader may not look into is an error (`hnx strategy measure` records a
  finding, the hub's `records-lanes` source fails), never an empty lane.
