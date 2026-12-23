---
group: Fixed
---
lake MCP server over HTTP: an agent can pass values in `params` again. The argument was declared as a bare object; an agent runtime added `"properties": {}` to it and the model server's grammar then allowed only `{}`, so every query with a `:name` placeholder was refused.
