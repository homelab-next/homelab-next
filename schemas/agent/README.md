# schemas/agent

Contracts for the agent layer (library: `homelabnext.agent`, guide: `docs/agent.md`).

| Schema | What it is |
|---|---|
| `profile` | a **compiled** profile: parts by logical id, grants, the permission ceiling they were checked against, hard budgets, `reads_untrusted` (1.1), `include` (1.2: rules for linked knowledge in the pack, seeded only from grants; 1.4: an optional `detail`, `summary` or `outline`, absent meaning the whole content), `tlp_ceiling` (1.5), `platform_scopes` and `memory_limits` (1.6: per-scope memory record caps and `keep_last` compaction, ADR-0037; 1.7: `memory_limits.bytes`, a per-scope byte cap; 1.9: `memory_consolidation` and `memory_index`, ADR-0050), digest, provenance |
| `context_manifest` | what goes into one agent's context pack and in which tier order (stable, session, volatile); pre-gates; memory scopes; `screen` (1.1: redaction of untrusted sections, on by default); `profiles` (1.2: the profiles it feeds, checked by `start_session` and `hnx agent lint`); a static section's `tlp` (1.3: its label in the pack's, ADR-0037 decision 8); an input section's `live` (1.4: its items are live state, ADR-0050); the section source `dispatch` (1.5: a run's own text, ADR-0068; 1.6: it may declare items) |
| `pregate_output` | the verdict of a mandatory pre-run check (`ok`, `degraded`, `stale`, `failed`) |
| `report_result` | what an agent hands back: `pack_id`, cites, unknowns, memory updates; `output` (1.1: the structured result an actor may act on); a memory update's `sources` and the `verify` op (1.2, ADR-0037 decisions 7 and 15); the consolidation fields of a memory update (1.3, ADR-0050) |
| `run_pack_request` | a draft: what `hnx agent run pack` is asked for, one dispatch of one run (ADR-0068); the dispatch text may be in named parts, with register items (1.1) |
| `run_pack_result` | a draft: a run record's `result.json`, a stored pack's digests and grants or the class of why there is none (ADR-0068) |
| `run_report_request` | a draft: what `hnx agent run report` is told of a finished run (ADR-0068) |
| `run_report_outcome` | a draft: a run record's `outcome.json`, what became of its report, names and numbers only (ADR-0068) |
| `ledger_value` | a draft: one value of the coordinator's fleet ledger (ADR-0035), an open item, a closed one, an exception line or a rollup of counts; closed objects with no free text |
| `handoff` | a reader -> actor handoff: the reader, the actor, the schema the reader's `output` must satisfy, and the broker actions the actor may take with params bound to constrained output fields (G-04) |
| `golden_task` | the `homelabnext.golden` suite file format (the loader and this schema reject the same negatives); 1.1 adds the tool-using suites of the Code Mode golden harness: `modes`, `grant`, `max_turns`, a task's `fixtures`, `inject` and `checks` (`docs/codemode.md`, CM-6); 1.2 adds decision suites for a decision role: `kind: decision`, a task's `question` (the noul question about its `prompt`) and the `probability` scorer (a `min`/`max` band) |
| `prompt_template` | a prompt: trusted `system`/`instructions` text plus slots, each declaring `trust: trusted\|untrusted`; untrusted slots render only fenced (G-01) |
| `task_eval` | one agent's task-eval suite: fixture world and graders (`docs/agent.md`, "Task evals") |
| `injection_corpus` | the versioned prompt-injection corpus: per case a payload, a canary and/or forbidden tool, and the fake model's markers (G-02) |

`platform/agent_profile` is the lean runtime view of a profile; `agent/profile` is the compiler's
output and carries everything needed to audit it.

Rules JSON Schema cannot express are enforced in code and tested: grants subset of ceiling
(`homelabnext.agent.check_ceiling`; a reader, `reads_untrusted` true or absent, holds no
exec, file-write, egress or credential grant: `homelabnext.agent.readers`; the ceiling that counts is the separately owned
`CeilingPolicy`, not the `ceiling` copied into the profile), digest equals content and, with a
reviewed lock, the pinned digest (`verify_profile`), unique task ids
(the golden loader), `pack_id` equals the pack hash, must-cite coverage, every memory source is an identifier the pack rendered and the 64 `memory_updates` / 128 `cites` limits (`validate_report`), no untrusted
placeholder in trusted text and every trusted slot used (`lint_template`), and corpus cases whose
markers are present and whose canary is absent in the decoded payload (`parse_corpus`).
