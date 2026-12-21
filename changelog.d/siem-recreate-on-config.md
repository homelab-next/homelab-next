---
group: Fixed
---
module `wazuh`: a changed configuration file, enrolment certificate or enrolment password now takes effect. The role restarted the container, but the manager's image copies its mounted files on a container's first start only, so the old ones stayed in use and the run still reported success. The role recreates the container instead, and health compares the enrolment certificate and password in use with the ones it wrote.
