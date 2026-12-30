---
group: Fixed
---
- `fix(decide)`: a 429 that `memory-files` `screen` waits out no longer counts as an unanswered ask against [ADR-0055](docs/adr/0055-clef-decision-questions-and-distillation.md)'s counters, so `DecideGateNobodyAnswers` does not fire on a busy minute; `ask_question` gains `skip_count`.
