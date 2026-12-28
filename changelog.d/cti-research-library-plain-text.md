---
group: Fixed
---
`cti-research`: a report that cited the account's own document library was always refused. The research service keeps an uploaded markdown digest as plain text, and the driver looked for markdown headings and list marks, so no citation had a known page. It now reads the digest's entries as the service keeps them, one result row it cannot read no longer hides the others, and the record's `library` part counts why any citation has no page. A citation of a document that names no page per entry is still refused.
