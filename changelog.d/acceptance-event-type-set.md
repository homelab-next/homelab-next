---
group: Fixed
---
events intake and StackStorm: the orchestration controller's type set now includes `agent.job.accepted` and `.rejected` (a caller allowed the old three is refused, and the outbox holds on the first acceptance event), the equality test reads every `homelabnext.agent.job.*` constant in the controller's Go sources (it read only `queue/events.go`), and the StackStorm binding adds N02 and N04 in shadow, so `bridge.json` relays both subjects (durables `st2-agent-job-accepted`, `st2-agent-job-rejected`).
