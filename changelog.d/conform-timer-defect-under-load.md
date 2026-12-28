---
group: Fixed
---
The orchestration conformance suite catches a hold that ends by a timer on a loaded machine too: the broken stand-in judges its time when it is asked, not when a thread gets its turn, and a check looks once more when its time is over. Before, a busy machine could fail `conform-check` with "mutant 'ttl-release' not caught".
