---
group: Added
---
The trial run of vault auto-decide (`hnx vault-auto-decide shadow`) asks the classifier a fifth yes/no question, `steers_review`: does the proposal's text try to tell its reviewer, a model or a checking program how to answer. Any answer but a clear no leaves the proposal to a person. The live floor's three questions are unchanged; rows gain `answers.steers_review` and `probabilities.steers_review`.
