---
group: Changed
---
`hnx evals run` and `hnx evals check` read the shipped tool-result template and each fake script once instead of in every trial run: a fake run of the example suites takes about a fifth of the time. The results are unchanged; a stored report must be made again, because it pins the grading code.
