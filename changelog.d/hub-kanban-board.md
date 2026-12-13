---
group: Changed
---
Status hub register pages: the Kanban page is a board of coloured columns side by side (project cards with a step progress bar and next step, step cards naming their project, age and priority badges, an owner filter, 30 cards per column with a link to the rest, and a three-line Moving/Stuck/Projects summary), every register page has a search box (a `GET` form to the same page, so these routes now send `form-action 'self'`; still no script), and the page header, stat tile and age badge helpers the other register pages will share.
