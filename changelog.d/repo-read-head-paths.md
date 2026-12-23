---
group: Fixed
---
agent tools: `hnx repo mcp` `show_file_at_commit` now serves only a path that exists at the served head, so a file that was deleted or moved out of a caller's grants can no longer be read by commit id.
