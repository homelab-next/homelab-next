---
group: Added
---
`hnx decide audit`: `silent` reports a gate (a gateway caller key) that answered no decision call inside its window, from the usage log; `agreement` reports a gate whose sampled answers agree with the main reasoner less often than a set level (`homelabnext.decide.audit.sample_agreement` makes the records; counts only, no text). Exit 0 pass, 1 fail, 100 could not measure, so each works as a lab-checks criterion.
