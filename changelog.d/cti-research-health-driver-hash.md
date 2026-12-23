---
group: Fixed
---
`cti-research`: the health hook compared the installed driver with a hash of the source without its last line break, so it could never pass. A source check now refuses that form of hash anywhere in the modules and roles.
