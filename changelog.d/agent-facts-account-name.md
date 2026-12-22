---
group: Changed
---
agent-facts: the server's default account and group are `hnx-facts` (before: `hnx-agent-facts`, which the agent audit takes for an AI agent and stops the controller's deploy at). An install that used the default: run the module's install again (its files move to the new account), then remove the old one with `userdel hnx-agent-facts` and, if the group is left, `groupdel hnx-agent-facts`.
