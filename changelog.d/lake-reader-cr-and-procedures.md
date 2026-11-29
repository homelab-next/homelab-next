---
group: Fixed
---
Lake reader hardening: the read-only SQL gate and the parameter scanner end a `--` comment at CR as well as LF (as the engine does), and a read-only red reader's generated table rule now carries a trivially true row filter so the engine refuses `ALTER TABLE ... EXECUTE` for it (writers keep none).
