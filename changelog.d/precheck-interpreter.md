group: Fixed

- `make precheck PY=<venv>/bin/python` from a shell where that venv is not active: the gates that call
  `python3` now get that venv's interpreter.
