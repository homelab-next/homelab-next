---
group: Security
---
Module `honeypot`: the install, health and upgrade hooks give the lake script its login in a file only root can read, removed afterwards, instead of through the process environment. A lake script installed before the units' credential file existed is brought up by the install play, not by the upgrade hook. A new test reads every play, role and module for a task `environment:` that carries a secret and lists the places that still do.
