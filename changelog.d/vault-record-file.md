---
group: Added
---
`hnx vault mcp`: a lane can have a `record_file`, one file with one size and one declared record shape, and the tool `append_records` that only adds to it. The settings are refused when another lane may write the same file. It may lie directly in the lane's own findings folder, as `.jsonl`, `.yml` or `.yaml`; `list_vault_files` names it under `record_files`, never among the findings. An update holds only the lines it adds (`hnx-vault-records/1`), so a person may change the file at any time; whatever applies the outbox has to know that format.
