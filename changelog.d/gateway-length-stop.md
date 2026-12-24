---
group: Added
---

- The gateway's usage record says when a chat call stopped at its output limit (`length_stop`): `empty` when the whole limit went into reasoning and the caller got no answer, else `partial`. Until now such a call looked like any other answered call.
