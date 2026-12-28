---
group: Security
---
- media-automation: Tdarr 3.04.00 to 3.13.00, an image with far fewer known flaws that have a fix. Tdarr's
  database (libraries, accounts, flows) is now kept in the data root: before, every replacement of the
  container lost it, and the web interface again let the first visitor create the administrator. A converge
  over a running stack copies the database out before it replaces the container.
