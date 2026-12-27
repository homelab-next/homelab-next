---
group: Added
---
`hnx decide ask QUESTION` asks one registered decision question (ADR-0055 decision 7): the fast role first, then the fallback role; a person decides, or a fail-open caller is let through, when neither is sure. It counts each fall-through in a textfile metric, and module `prometheus` alerts when a gate fails open (`DecideGateFailedOpen`) or is mostly answered by the fallback (`DecideGateMostlyFallback`).
