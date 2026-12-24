---
group: Fixed
---
context module: two builds of the image from one commit now give one digest. The build no longer keeps apt's logs and ldconfig's cache, and compiles the installed packages' byte-code by content hash with a fixed seed. Rebuild the image to get it; nothing changes for one already running.
