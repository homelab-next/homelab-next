---
group: Added
---
gateway: a backend may declare the context window it serves (spec `backends.<svc>.context_tokens`, rendered as a deployment's `max_context_tokens`), and a request that may not fit goes to another deployment of the role first. Before, it got the upstream's 4xx. Needs a new gateway image before a spec declares it (an older gateway refuses the unknown key).
