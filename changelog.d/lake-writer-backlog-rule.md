---
group: Fixed
---
`LakeWriterCommitSlowerThanStaging` needs a backlog to fire: a rising pending count or an oldest staged object past half its limit, so a writer that commits in steps no longer trips it; a stopped writer now does.
