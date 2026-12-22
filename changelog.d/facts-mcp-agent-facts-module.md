`hnx facts mcp` and the module `agent-facts` (off by default): read-only facts for the agents that manage the
agent fleet, computed on each call: profiles against the run schedule and job history, adjudication verdicts
per agent, proposals that share a rule id, and open tasking items already cited as resolved. A source that
cannot be read is an error, never an empty answer.
