---
group: Added
---
ansible/roles/broker: `broker_orchestrator_jobs_url` sets the controller's POST /jobs URL for the agent.job.submit handler (https, or http only to loopback; refused together with an ORCHESTRATOR_JOBS_URL secret reference); the default is unchanged.
