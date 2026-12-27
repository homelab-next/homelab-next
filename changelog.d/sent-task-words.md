---
group: Changed
---
The task of an agent sent from the status hub asks for a short answer to that one item: not the agent's scheduled round, the cause first (or what is missing to find it), what was checked, then what to do. `words.sent_agents` in views.yml (views 1.29, optional) adds the site's own text to it, for every sent agent (`all`, at most 600 characters) and for one (`agents.<key>`, at most 300); no page shows it. A long reading is now cut shorter, down to 100 characters, where the task would pass 4000.
