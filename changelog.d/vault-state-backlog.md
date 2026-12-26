---
group: Fixed
---
`hnx vault mcp`: a state file no longer stops taking updates after 200 of them. Only updates that the snapshot does not show yet count towards "the sync is behind", and the server deletes the records that nothing can still wait for.
