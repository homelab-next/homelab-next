---
group: Security
---
Secrets stay out of the process environment. The lake MCP server, the source census command line (and the risk, brief and retro readers that share it), the defence-graph builder and the retro job read the lake password from its owner-only file and put it into their own process environment, which every child process inherits. It is now handed to the engine client inside the process (`make_clients(password_reader=...)`).
