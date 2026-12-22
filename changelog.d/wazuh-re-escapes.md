---
group: Fixed
---
Wazuh rule compiler: patterns are written as the engine reads them. Its XML reader decodes no entity, so a `>`, `<` or `&` in a compiled value never matched, and the atomic groups of a `|re` value with a backslash or quote made analysisd refuse the whole Sigma bundle. A pattern that needs a written `<` (lookbehind, named group) or that PCRE2 refuses is now left out of the bundle, naming the rule.
