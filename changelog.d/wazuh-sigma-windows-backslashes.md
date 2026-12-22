---
group: Fixed
---
compiled Windows Sigma rules match what the SIEM engine stores: its Windows decoder keeps `win.eventdata.*` with every backslash doubled and each double quote escaped, so a pattern with a backslash between two literals loaded cleanly and never fired (and an exclusion written that way never excluded). The `wazuh` backend now takes both forms in every modifier, and `detections run` also runs a Windows rule's fixtures in the stored form and fails when the result differs.
