---
group: Fixed
---
TLP: `markers()` reads a field named `tlp` (`{"tlp": "red"}`, as a mapping or as JSON, YAML or printed text); an unknown value in it is `red`. Such a field can only raise a label: text holding one can now be labelled higher, or held back from release, and a context document with no TLP marker stays `red` whatever fields it holds.
