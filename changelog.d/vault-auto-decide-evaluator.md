---
group: Added
---
`hnx vault auto-decide eval` and `backtest`: a pure evaluator that judges a vault proposal and the validator's verdict on it with a written policy (`schemas/broker/auto_decide`, a draft; sample in `examples/vault-auto-decide/`), a hard never-automatic list in code that no policy can shorten, a check that the verdict judged this exact text, and a read-only backtest against the operator's past decisions. Nothing acts on it yet.
