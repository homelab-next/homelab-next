---
group: Added
---
`hnx prompt-check observe`: a record-only door for a caller that starts its own cloud model client (arguments outside the guard's allowed shape). It checks the prompt on stdin in observe mode whatever the settings say, writes one text-free record line and never refuses. In observe mode the guard now also records the content classes of a call shape it does not know, and a prompt the check could not read or finish is `observed` with `checked: false` (never `allowed`, and no longer a block while observing); enforce mode is unchanged. Every record carries `checked`.
