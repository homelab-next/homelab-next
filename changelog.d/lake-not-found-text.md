---
group: Fixed
---
A lake error for a missing table, column, schema or catalog (`UnknownTable`) now reads as its plain message, like every other lake error; before, `str()` returned it quoted and escaped. It is still a `KeyError`.
