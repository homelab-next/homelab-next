---
group: Fixed
---
broker (audit findings): one peer uid can no longer hold every shared connection slot (`max_per_uid`, default 8 of 32; relays keep their own pool); a request id with a lone surrogate is audited as a refusal instead of making the audit record unwritable (`state._dumps` falls back to ASCII escapes); the proposal importer opens each file once with no link following, no FIFO blocking and a bounded read.
