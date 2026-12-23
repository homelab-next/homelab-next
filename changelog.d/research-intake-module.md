---
group: Added
---
Module `research-intake` (draft, 0.1.0): the way in for files on a closed research machine. One listed sender posts one file with its origin over TLS; it is streamed unopened to a noexec disk under its SHA-256, and every request, taken or refused, is one index line. The machine gets no way out: the play places only the SHA-256 of each sender's key with its address and dates, and another machine reads the index through a forced SSH command.
