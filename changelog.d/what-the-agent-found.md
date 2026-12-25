---
group: Added
---
status hub: after "Send an agent", the page of the item says what the agent found in that run, on the website and in the phone app: its own summary first, the rest to unfold, or in plain words why there is no answer to show. `hnx orchestration agent-answers` makes the record on the agent's host (new draft schema `status/agent_answers`) and ties a note to its run by the controller's times, never by the agent's word; `status_hub_agent_answers_dir` turns the part on (off by default). A pull can ask an account for one of several records by name (`ask`; `hnx-status-reader --record`). Where the part is on, the task of a sent agent asks it to say what is wrong in the title of what it writes. Who sent an agent reads "Sent by you".
