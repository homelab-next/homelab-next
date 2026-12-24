---
group: Security
---
threat-intel (MISP): the administrator's password and API key are no longer handed to the application's container, whose entrypoint passes them as command arguments at every start (a host that logs commands keeps them). The role sets both itself, on standard input or through a wrapper, only when they are not already accepted. A first install publishes its port only after the password is set, because the application's first account has a public default password until then. The next run recreates the container once.
