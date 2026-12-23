---
group: Fixed
---
- **Status hub:** the Approvals page says "nothing was sent" or "refused" only when that is known.
  A decision whose answer is lost, replaced by an error page from something in between, or cut off
  between the hub and the broker (access-log outcome `unknown`) now reads "it is not known whether your
  decision arrived"; with auto-refresh on, the card then says it no longer waits for a decision or is
  still waiting. "Approve with changes" on a request already approved as filed (or the reverse) is now
  refused (`409`) with what is on file, where it answered "already approved" and dropped the edits.
  A sign-in proxy's `401` reads "You are signed out, so nothing was sent". An HTML error page is no
  longer printed into the card.
