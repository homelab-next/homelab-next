---
group: Added
---
The secrets spec takes `mentioned: [{match, why}]` for names the files write down and nothing reads, such as an old name in a lesson. `hnx secrets plan` lists them apart, `--strict` asks no rule or owner of them, and `seed`, `rotate` and `audit` leave them alone. `--strict` refuses an entry that has a rule, an owner, an exception or a reader, or matches nothing.
