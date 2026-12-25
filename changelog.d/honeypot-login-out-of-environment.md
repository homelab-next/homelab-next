---
group: Security
---
Module `honeypot`: the lake login read from the unit's credential file stays inside the process. It was put into the process environment, which every child process inherits; it is now handed to the engine client (`make_clients(password_reader=...)`). An empty credential file is refused by name.
