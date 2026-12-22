---
group: Added
---
An alert in the case store says when, where, who and which record: the `alert.created` event (schema 1.4) carries an optional `data.origin` (rule, level, Windows account), and `alert-intake` hands one neutral set of details to a case store adapter that has `annotate`; the DFIR-IRIS adapter writes them on the alert. Before, only the title arrived.
