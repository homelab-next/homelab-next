---
group: Added
---
a request can now be approved with changes. The Approvals card gets an *Edit before approving* box (the proposal text, never the bridge header, and a note) and an *Approve with changes* button; the broker's `approve` accepts `modified_text`, `modified_param` and `modified_digest` (approval schema 1.1, audit schema 1.5), binds the approval to the request digest as filed and to the digest of the edited text, never edits the request, and returns `approved_text`, `modified: true` and both digests from the owner's `status`. An approval without the fields is unchanged. See `docs/broker.md#approval-with-changes`.
