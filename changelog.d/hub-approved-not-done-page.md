---
group: Added
---
The status hub has a page "Approved, not done yet" (`hnx status serve --approved`, role variable `status_hub_approved_dir`, panel `approved`, views schema 1.21): the approved items that wait, each with the investigator's answer, its sentence and who acts next, from a record of the new draft schema `status/approved_items`. Private tier only, off by default, and it acts on nothing. A missing, old, cut or malformed record reads "cannot tell", never "nothing is waiting".
