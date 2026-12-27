---
group: Fixed
---
TLP: `markers()` reads a field named `tlp` (`{"tlp": "red"}`, as a mapping or as JSON, YAML or printed text); an unknown value in it is `red`. Such a field was missed, so text holding one can now be labelled, or held back from release, where it was not; a context document whose only label is such a field now takes that label instead of `red`.
