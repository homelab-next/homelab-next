---
group: Added
---
Untrusted-data envelope for tool output (`homelabnext/agent/envelope.py`): PARLEY wraps every successful tool result as `<untrusted source=".." tool="..">` with angle brackets escaped, so data cannot close it; injection corpus gains `tool-call-log-line-upload` (54 cases) and a PARLEY canary test checks a result that orders a call or an upload is wrapped and not followed.
