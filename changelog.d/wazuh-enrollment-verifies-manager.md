---
group: Fixed
---
SIEM agent enrolment now verifies the manager: the `wazuh` module issues the enrolment service's certificate from the stack's CA (`wazuh_enrollment_cert_names`), the `wazuh_agent` role publishes the enrolment CA (`secret:siem/enrollment-ca`) to the guest and installs with `WAZUH_REGISTRATION_CA`, and `agent_rehome` enrols with `-v <CA>`. A missing CA secret stops the run before any password is sent.
