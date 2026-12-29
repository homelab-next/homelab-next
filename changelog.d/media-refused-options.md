---
group: Fixed
---
media: a library `options.xml` that is refused is now found before anything stops the server, also when the same run restarts it for the transcode throttling. A step that fails while the role has the server stopped starts it again, if it ran before; the run still fails with the same error.
