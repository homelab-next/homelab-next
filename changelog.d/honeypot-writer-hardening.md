---
group: Fixed
---
honeypot lake writer and report (audit findings): a number in a text field is landed as text and an over-long row is quarantined instead of stopping the writer for good; only JSON whitespace is stripped from a spool line so a sender cannot forge `peer_ip`; a spool that rotated and regrew past the saved offset is detected by its first bytes and restarted; the geo enrichment rows are type-checked and size-bounded so one bad value cannot stop the report; attacker-typed text goes into the brief prompt as one JSON array of data.
