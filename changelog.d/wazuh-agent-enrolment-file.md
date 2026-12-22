---
group: Security
---
The `wazuh_agent` role no longer hands the enrolment password to the package installer as an environment variable, which a `become` method such as sudo records in its log. The role writes the agent's password file (`/var/ossec/etc/authd.pass`, 0640 root:wazuh) after the install and before the first start. An enrolled agent is not touched, except that a password file it already has is replaced when the value changes. A site that used the old role should rotate the enrolment password.
