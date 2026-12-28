---
group: Fixed
---
The credential mask no longer reads the sudo tag `NOPASSWD:` as a password key: the command path after it stays readable, so an agent can judge a sudo rule. Anything else after it, and `PASSWD:`, is masked as before.
