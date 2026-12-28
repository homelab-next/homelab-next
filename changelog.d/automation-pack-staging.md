---
group: Changed
---
StackStorm role: a new pack release is staged with one archive and one unpack instead of one copy a file, and the rules' `enabled:` flags are set and read back with five commands at most instead of two a rule. Same files, owners and modes; a first install is faster. The run now fails when a rule does not read back exactly as set (a trailing space on the line, a second `enabled` key), and refuses a rules folder with a link, a hidden file or another file type, which the application would load and the role would not have switched off.
