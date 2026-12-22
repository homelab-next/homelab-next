---
group: Added
---
- module `llamacpp`: in decision mode the unit gains an `ExecStartPost` (`hnx-llamacpp-longcheck`) that posts a state of `llamacpp_decision_state_chars` characters (default 20000; 0 turns it off) once the server is healthy, and fails the start unless it is answered. The role now refuses a decision-mode `llamacpp_context_size` under 0.6 tokens a character (12000 for the default), and after three failed starts the unit stays failed. Raise the context or lower the value.
- `ModelClient.decide` and the question evaluation refuse a decision `state` past 20000 characters (`DECISION_STATE_MAX_CHARS`) before any request.
