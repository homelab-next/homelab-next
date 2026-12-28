---
group: Fixed
---
A dry run (`--check`) of many module hooks no longer fails on what an earlier, skipped step would
have read. Reads run in the dry run too, so it judges the real state. Where the earlier step changes
something or needs a sign-in, the later steps are left out and the output says what was not looked at.
