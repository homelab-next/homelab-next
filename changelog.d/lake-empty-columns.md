---
group: Fixed
---
Log pipeline: columns that existed in the lake but were empty on every row are filled: `process_activity.parent_process_name` (Sysmon and Security 4688) and `parent_process_pid` (also auditd), `file_activity.file_name` and `file_size`, `raw_archive.rule_level` and `agent_ip`, and for a Windows logon `authentication.logon_type_id` and the source address. A test now fails when a lake column is neither filled by the example records nor listed with a reason. A hunt or a rule baseline on one of them always found nothing.
