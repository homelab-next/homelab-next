---
group: Fixed
---
SIEM module: a dry run (`ansible-playbook --check --diff`) now shows the native rule and decoder files, the compiled Sigma bundles, removed files and the alert integration's files that would change (it reported none of them), and says in one line what it does not look at. It now needs the `hnx` command on the controller, as a real run does.
