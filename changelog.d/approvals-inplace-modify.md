---
group: Fixed
---
the status hub's Approvals page no longer needs the Back button. A card opens and closes in place (native `<details>`), a decision (Approve, Deny) is posted without leaving the page and the card shows its new state with the "Needs your approval" count updated, and the filter and sort chips swap the board without adding a history entry; with scripting off the same forms and links still work, and a decision answers `303` back to the page instead of a result page. A card that cannot be decided (already approved and waiting to be applied, or read only) says so in plain words, with who and when, instead of showing nothing.
