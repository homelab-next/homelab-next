---
group: Fixed
---
Role `wazuh_agent`: a changed enrolment password now restarts an agent that has no key yet. The running agent keeps the password it read at its first try, so the manager refused it until someone restarted the service. An enrolled agent is not restarted for a changed password.
