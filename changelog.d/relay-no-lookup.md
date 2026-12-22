---
group: Fixed
---
The update relay no longer resolves a name that is not on the asking client's list: the refusal comes before any DNS lookup, so a chosen name cannot carry data out. A listed name is still checked for a private address.
