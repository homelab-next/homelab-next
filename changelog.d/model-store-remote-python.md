---
group: Fixed
---
model_store: the step that checks a downloaded file and moves it into the store runs with the managed host's Python. It used the control machine's path, so a first fetch on another machine stopped there unless `ansible_python_interpreter` was set.
