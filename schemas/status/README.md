# schemas/status

The status hub's contracts (ADR-0013, `docs/status.md`). The sources themselves are part of the
service registry (`status_sources:` in `schemas/platform/service.json` 2.1).

| Schema | What |
|---|---|
| `observation.schema.json` | one reading of one item of one module: `source` (a registered status-source id), `module`, `item`, `state` (`ok`, `warn`, `fail`, `unknown`, `stale`), `summary`, optional `link` (a logical id or a relative path, never a URL or an address), `observed_at`, `expires_at`, optional `value` and `work` (a live-work count). It is also the `data` of the `homelabnext.status.observed` event (`schemas/events/`) |
| `views.schema.json` | `views.yml`: the shell (`title`, `main`, optional `act_via` service) and the left menu; each entry is a built-in panel (`exceptions`, `grid`, `sources`) with an optional `select` of sources or modules, or an `external` link to a registry service (`optional` when the service may be absent). Consumed by `homelabnext.status.views` |
| `brief.schema.json` | one dated daily brief (`hnx brief write`; docs/brief.md): its sections, their state and who wrote each text block |
| `app_home.schema.json`, `app_reading.schema.json`, `app_requests.schema.json`, `app_request.schema.json`, `app_brief.schema.json`, `app_projects.schema.json`, `app_site.schema.json` | the answers under `/app` that the phone app reads (`docs/status.md`, "The hub's data for the phone app"): what the signed-in pages say, as plain text and figures. A figure that could not be read is null with a sentence that says why; `app_requests` has no field for a proposal's text or a form token, and `app_request` refuses a token for a person who may not decide; `app_site` has no field for an address or a secret. Checked by the tests, not at run time |
| `answers.schema.json` | `answers.json`: the answers to the written questions as the hub writes them from its table, for the lab's one reader (`docs/status.md`, "Answering a question") |
| `approved_items.schema.json` | the record behind the page "Approved, not done yet": the approved items that wait, each with the investigator's answer in one fixed word and its words as data, and when the ledger was read. What may not be shown is left out by whoever writes the record |
| `case_alerts.schema.json` | the open alerts of the case store, each with its id and a digest of what a person sees (`hnx cases alerts-record`; `docs/status.md`, "Close one alert") |
| `agent_answers.schema.json` | what one agent, or several, found in the runs a person sent them on (`hnx orchestration agent-answers record`; `docs/status.md`, "Send an agent"): one answer for each run the hub asked for, tied to the run by the controller's times, or the fixed word that says why there is none. Never a run that somebody else asked for |
| `fleet_record.schema.json` | the fleet record (`hnx orchestration fleet-record fold`; `docs/orchestration-telemetry.md`): who works on what, what is blocked, what was handed over, what ended, in ids, fixed words and times only. A section says which of its sources could not be read, and how many rows were cut |
| `lab_map.schema.json` | the site's layout for the page "Lab map": its machines, groups and places on the circle, and where a reading that names no machine belongs |
| `file_results.schema.json` | the file behind the page "Files handed in": the lines of the AssemblyLine triage log, one per submission. Untrusted: the hub checks each line on its own and computes the verdict word itself |
| `attack_tests.schema.json` | the file behind the page "Attack tests": the results of a site's own harmless attack tests and the alarm rules none of them expects. The hub checks each entry on its own and computes since when a test is missed |
| `memory_page.schema.json` | the answer of the `memory-files` command `page` (`modules/memory-files/docs/page.md`; ADR-0070, proposed): memory entries with their text and places. The hub's page `/memory` checks what it is given against it |
| `memory_note.schema.json` | the answer of the same command to a `note` request (ADR-0070, proposed): the data of a take-out or send note for picked entries, or why there is none. Ids and positions, no text. The memory reader checks what it is given against it |
| `agent_activity.schema.json` | the summary tier of one agent activity event (stage 1b): ids, runtime, surface, host, project, model, agent, kind, tool name, outcome, tokens, cost. Never a prompt, command, tool input or output. Also the `data` of `homelabnext.agent.activity` |
| `agent_activity_detail.schema.json` | the private detail of one event: prompt, command, tool input and output, error, approval with its payload; redacted and capped by the hub, never on the bus |
| `roster.schema.json` | `roster.yml`: where the Agent roster page reads the compiled profiles, broker manifests, workflow packs and model roles, plus each profile's owner, runtime and one line on what it does (never its grants) |
| `last_run.schema.json` | the record a role timer's job leaves on its host (the shared writer of role `last_run`, on start and on stop): job id, unit, host, the schedule the host runs (`on_calendar`, `randomized_delay_s`), start and end times, `running`, and systemd's `result`, `exit_code` and `exit_status`. Read by the `job-last-run` mapping (`docs/status.md`) |
| `orchestration_export.schema.json` | one line of `hnx orchestration export` (`homelabnext.orchestration.export/1`): the header (the store's job sources, retention, export time), a job (its `agent.job.finished` envelope, or null, and when its turns settled) or a turn (the neutral turn record, with the record's own patterns); every object closed. The rollup (`homelabnext.orchestration.rollup/1`) has no schema yet: it may still change in place until the first release |
| `agents.schema.json` | `agents.yml`: the activity store, retention, caps, stuck thresholds, the private tier's front door, the push ingest's senders (secret references only) |

The `status.json` document the hub renders is documented in `docs/status.md` (schema string
`homelabnext.status/1`). Evolution is additive within a major version (`tools/schema_check.py`).

Every pattern ends in `$(?!\n)`, as in `schemas/platform/service.json` 2.0: Python's `re` (the
repository's validators) lets `$` match before a trailing newline, ECMA-262 does not. The guard is
the same language under JSON Schema's ECMA-262 semantics, so `tools/schema_check.py` accepts adding
it within a major version (the negatives `*-trailing-newline.*` pin it). `source` is the shared
`ids/common` slug, which carries the same guard.
