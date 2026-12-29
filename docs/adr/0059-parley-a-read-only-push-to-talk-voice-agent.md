---
summary: PARLEY is a read-only push-to-talk voice page; tools only over read-only MCP, a code gate between model and speech, details to a screen, every call logged.
summary_of: outline:sha256:ec2bc9472feacd19
build: partly
---
# ADR-0059: PARLEY, a read-only push-to-talk voice agent

- **Status:** accepted (by the operator, 2026-12-25; built and in use; the talk key from anywhere and
  Silero are dropped; open: the operator's own spoken question (step 6), the `voice` slot contract,
  the `voice_tool_call` schema and the Pipecat wiring of decision 2)
- **Date:** 2026-12-12
- **Related:** ADR-0002, ADR-0007, ADR-0009, ADR-0011, ADR-0017, ADR-0023, ADR-0024, ADR-0025,
  ADR-0033, ADR-0038, ADR-0040, ADR-0045, ADR-0047, ADR-0049, [mcp](../mcp.md),
  [modules](../modules.md), [events](../events.md), [broker](../broker.md),
  [orchestration telemetry](../orchestration-telemetry.md), `homelabnext/cases_mcp.py`,
  `homelabnext/metrics_mcp.py`, `orchestrator/internal/api/auth.go`
- **Depends-on:** ADR-0026, ADR-0027, ADR-0030, ADR-0034
- **Amended:** 2026-12-29, decided by the operator: the talk key that works from anywhere and a
  second voice detector (Silero) are dropped until the service has been used

## Context

The operator wants to ask the lab what is going on by voice: what the orchestrator has queued,
running and failed, and what a case in the case manager holds. PARLEY (Push-to-talk Agent for
Reading Lab Events & You) is that interface. The operator's brief is decided and not reopened here:

- **v1 only reads.** Tasking (v2) comes later behind a confirmation on the screen. A misheard word
  must never start anything.
- **Pipecat** is the pipeline framework; speech is local: faster-whisper (speech to text), the
  lab's own `tts` service in the operator's cloned voice (text to speech; no stock voice, see the
  answers of 2026-12-13), a voice-activity check. Step 4 builds the talk window and the speech as
  plain code behind small interfaces that a Pipecat pipeline can call; whether Pipecat carries
  the socket is open (decision 2).
- **The model is any OpenAI-compatible endpoint named in configuration.** The operator changes
  engines often, so there is no engine-specific code.
- **Tools come over MCP.** `hnx cases mcp` is reused as it is; the orchestrator gets a read-only
  MCP surface of its own (ADR-0026 decision 6). No write tool exists anywhere in v1.
- **Speech is a short summary.** Hashes, addresses, indicator lists and long tables go to a screen,
  and PARLEY says that they did.
- **One operator, one page**, on the lab's own networks, behind the existing edge and single
  sign-on; push-to-talk from the browser, no open microphone, no wake word.
- **Every tool call is logged**: who, which tool, which arguments, how large the result was.

The done line, which the implementation plan is ordered by:

| # | Done when |
|---|---|
| D1 | the page answers "what is in the queue right now" from live data |
| D2 | the page answers "what is open on case N" through the case-management MCP server |
| D3 | switching the model endpoint between two engines is a configuration change only |
| D4 | a request whose answer holds indicators speaks a summary and lands the details in ntfy |
| D5 | every tool call shows up in telemetry |

**What was verified** (2026-12-12; everything else in this ADR that was not is marked *check*):

- Two engines in use (a llama.cpp server on the lab server and a second OpenAI-compatible engine
  on the operator's desktop) return tool calls on `/v1/chat/completions`, plain and streamed, and
  answer from a tool result. One round took 1 to 3 s, with one 16 s outlier on the desktop engine.
  The desktop engine refuses a `Host` name it was not told to allow. Both serve from one shared
  pool, so voice competes with batch work.
- Pipecat v1.18.0 (read from its source at that tag): the OpenAI service takes a `base_url`; its
  `MCPClient` accepts stdio, SSE and streamable-HTTP parameters, keeps one session open, takes a
  `tools_filter` (a list of tool names; a tool not on it is never registered) and
  `tools_output_filters` (a function per tool whose return value is what the model gets); a tool
  result reaches the model as text with no size limit of Pipecat's own. No dedicated push-to-talk
  service was found; `ExternalUserTurnStrategies` hands turn start and stop to an outside source.
  SmallWebRTC needs no cloud account but needs our own signalling, and its media travels over UDP
  between the browser and the server, not through an HTTP proxy.
- `hnx cases mcp` (`make_http_server` in `homelabnext/metrics_mcp.py`): `POST` on one path with
  `Content-Type: application/json`, answered `200` with a JSON body or `202` for a notification;
  `GET`, `PUT`, `DELETE` and `PATCH` answer `405`; a request carrying `Origin` answers `403`; no
  session id is ever issued; no batch. It knows protocol versions `2025-06-18`, `2025-03-26` and
  `2024-11-05` and answers its newest when asked for another. Its listener has no authentication:
  whoever reaches the one address it binds reads the cases.
- The controller's API (`orchestrator/internal/api`; the operator's running controller has the same
  rule in its `auth.go`): a token of scope `read` may call exactly `GET`/`HEAD /jobs` (summaries of
  every caller's jobs, no task text and no answer) and `GET /admin/queue-summary`. Everything
  else, `GET /jobs/{id}` and `GET /admin/backend-inflight` included, needs another scope.
  `queue-summary`'s `by_state` counts every job ever stored, per state; `active` breaks the queued
  and running jobs down by agent; the oldest queued job's id and age are named.
- **Token reservations are exposed nowhere.** The token-weighted admission keeps a reserved weight
  per backend (`TokenReservedUnits`), which no route and no metric publishes. What is published
  is `GET /admin/backend-inflight`: per backend, the in-flight count and the run ids holding a
  *slot* reservation, to an `admin` token only.
- Licences, each from its repository's licence file: see decision 17.

Four house rules bear on the brief and shape the decisions below:

- **Telemetry is names and numbers, never text** (ADR-0025 decision 2, ADR-0047 decision 3: a
  tool-call span "never holds arguments or results"). The brief asks for arguments in the log.
- **Unlabelled data is `TLP:RED`, and every reader has a ceiling** (ADR-0033): case text may go
  only to a model and a notification channel whose declared ceiling is `red`.
- **Addresses come from the registry** (ADR-0002) and consumers name model roles (ADR-0007).
- **Products live in provider modules** (ADR-0027); a dependency is permissively licensed
  (CONTRIBUTING.md rule 8).

## Decision

### Components

1. **PARLEY is one provider module, `modules/parley`, in this repository.** It fills a new
   provisional slot `voice` (no contract yet, as `tts` and `chat` have none) with one container
   (`compose_app`) holding the Pipecat pipeline, the page and the speech-to-text model (the voice
   is a client of a separate `tts` service, decision 19). `parley`
   passes the module-id rule (`platform/module` `module_id`: lower case, not reserved, no `-shadow`)
   and names nothing else in the tree. Pipecat is the manifest's `product`; the speech libraries
   are its `aliases`, so the product-name lint allows their names inside the module and nowhere
   else. No new repository.

   | Component | New? | What it is |
   |---|---|---|
   | `modules/parley` (service, page, role) | new | the pipeline, the push-to-talk page, the gate and reducers of decisions 9 to 11 |
   | `hnx orchestration mcp` + feature module `orchestration-mcp` | new | the read-only status server of decision 8, shaped like `lake-mcp` |
   | record `telemetry/voice_tool_call` 1.0 (draft) | new | decision 13 |
   | slot `voice` in the slot registry | new | provisional, contract `null` |
   | `hnx cases mcp` | reused, unforked | the case manager's alerts, cases, IOCs, assets, timeline and notes |
   | the edge and forward auth (ADR-0034) | reused | the page's only way in |
   | the `inference` capability | reused | the model endpoint, by registry name |
   | the `notify` capability, through the broker | reused | the screen of decision 11 |
   | the secret store, the model store (ADR-0023) | reused | the model key; the pinned speech weights |

   *Rejected:* a feature module over separate `stt` and `tts` provider modules. It is the cleaner
   reading of ADR-0027, and it is three modules and two new contracts for one page; the speech
   engines are already swappable inside Pipecat by configuration. Revisit when a second consumer
   wants speech. *Rejected:* a project-tracker tool in v1. No read-only MCP server for the
   `projects` capability exists here, so it is not cheap; it is out of v1.

### The page, the transport and push-to-talk

2. **Audio travels over one WebSocket through the edge.** The page, its script and the WebSocket
   are one origin behind the edge's `hnx_forward_auth`, so every byte of v1, audio included,
   passes the sign-on. Pipecat's WebSocket transport carries the audio (*check*: the
   FastAPI WebSocket transport and its browser client at v1.18.0 carry 16 kHz microphone audio
   in and synthesized audio out). **Step 4 built the same protocol on a standard-library
   WebSocket** (`homelabnext/parley/ws.py`; text frames carry the talk commands and events,
   binary frames 16 kHz microphone audio in and one WAV per sentence out), because Pipecat is not
   installed where step 4 was built and nothing about its API may be claimed unread. Whether a
   Pipecat pipeline replaces that socket, with `Conversation` (`talk.py`) as what its processors
   call, stays open (*check* when step 5 installs it). *Rejected:* SmallWebRTC. Only its signalling would sit behind
   the edge; the media is UDP straight to the guest, which needs its own firewall openings and its
   own authentication of the media path, for a latency gain that does not matter on a lab network.
3. **Push-to-talk is a talk window the button opens and closes; nothing else lets audio in.**
   - *The talk key:* the page's button, and a key pressed while the page has focus (setting
     `talk.key`, a `KeyboardEvent.code`, default `Space`; ignored while the typed-question field
     has focus). A key that works from anywhere on the workstation is **not** built (answer 7).
   - *Button down:* the browser enables the microphone track and sends `talk_start`. The
     microphone track is disabled at every other time, so nothing leaves the browser.
   - *Button up:* the browser disables the track and sends `talk_stop`.
   - *Server:* a gate processor in front of speech-to-text drops every audio frame outside an
     open window, whatever the browser sends. `talk_start` opens the window and pushes the
     user-started-speaking frame; `talk_stop` closes it and pushes the user-stopped frame, which
     is what makes the segmented speech-to-text service transcribe. The user aggregator runs
     `ExternalUserTurnStrategies`: the button is the only source of turns.
   - *No endless listening:* a window closes by itself after `max_talk_s` (default 30) and says
     so; a connection idle for `idle_close_s` (default 900) is closed; a closed connection ends
     the session and drops its context.
   - *Barge-in:* `talk_start` while PARLEY is speaking or thinking interrupts: speech stops, the
     model call and any tool call of that turn are cancelled, and the new window opens.
   - *Voice activity does not take turns here.* It only answers "did this window hold speech":
     an empty press calls neither the model nor a tool. Step 4 answers it with an energy check
     in the standard library (`audio.has_speech`: 120 ms of 10 ms blocks above a fixed level)
     behind a function seam; Silero VAD stays the intended detector and is not built (*check*:
     whether the energy check is enough in the operator's room).
   - A typed question in a text field on the same page enters the pipeline after speech-to-text.
     It is the fallback when speech is down and what the offline tests drive.
4. **The sign-on identity is read at the WebSocket upgrade and bound to the session.** The
   registry row is `auth: idp` with `roles`; the edge strips every client-sent identity header and
   sets its own (ADR-0034 decision 4). PARLEY reads the username from the declared header set
   (`homelabnext.edge_identity.IDENTITY_HEADERS`, never a literal header name), refuses an
   upgrade that has none, refuses an upgrade whose `Origin` is not the page's own origin (the
   sign-on cookie is ambient, so another site could otherwise open the socket), and accepts
   connections from the edge's address only (*check*: the firewall rule other `auth: idp` rows
   use). The username is fixed for the life of the connection and is the `user` of every
   tool-call record. *Rejected:* PARLEY as its own OIDC client: a second login and more code for
   the same username.

### The model

5. **The model endpoint is configuration, named through the registry.** `llm.service` names a
   registry row of the `inference` capability (ADR-0002: no address in PARLEY's settings),
   `llm.model` the model or role alias, `llm.api_key` a `secret:` reference read from the secret
   store at deploy time, `llm.tlp_ceiling` the endpoint's declared ceiling. PARLEY speaks only
   the common subset both engines were verified on: `POST /v1/chat/completions` with `tools`,
   streamed or not. It uses no grammar, no response format, no parallel-tool-call switch and no
   engine-specific field. Switching engines is a change of `llm.service` and `llm.model` (D3).
   An engine that refuses unknown `Host` names is told the name PARLEY calls it by, in the
   engine's own settings; PARLEY has no code for it.
6. **Case text goes only to an endpoint declared `red`.** With `llm.tlp_ceiling` below `red` (or
   absent, ADR-0033 decision 6), PARLEY does not register the case tools and says so on the
   page; the orchestrator tools, whose rows hold no text, stay. The recommended endpoint is the
   lab's gateway (ADR-0038) under PARLEY's own key (ADR-0045 decision 6), which keeps ADR-0007
   (PARLEY names a role) and gives budgets and per-call usage records for nothing. An engine
   called directly is allowed by the same two settings and is the operator's choice (*check*: the
   gateway is live for this and passes streamed tool-call deltas through unchanged).

### Tools

7. **Every tool is an MCP tool on an allowlist, classed `read`; PARLEY has no tool of its own.**
   Each server is listed in PARLEY's settings with the exact tool names granted
   (`tools_filter`). At start PARLEY refuses to run when a granted tool is missing from the
   server, when a granted tool has no reducer (decision 9), or when a granted tool's class is not
   `read`. Every tool call of the model goes through one function, `dispatch`: allowlist, argument
   check against the tool's schema, time limit, the log record, the reducer. A turn makes at most
   `max_tool_calls` (default 4) calls.

   **Can Pipecat's client talk to `hnx cases mcp`? From both sources, yes; unproven until run.**

   | The server | Pipecat's `MCPClient` and the MCP SDK's streamable-HTTP client |
   |---|---|
   | refuses `Origin` | set no `Origin`: Pipecat passes only the headers of its parameters; the SDK sets `accept`, `content-type`, and the protocol-version and session headers when it has them. The browser never talks to an MCP server |
   | issues no session id | keep the session id unset, then open no `GET` stream and send no `DELETE` on close |
   | answers `405` to `GET` and `DELETE` | treat `405` on either as "not offered", without an error |
   | answers `202` with no body to a notification | accept it |
   | answers a request with plain `application/json` | read it as the response |
   | answers its newest protocol version to an unknown one | *check*: the SDK version Pipecat pins lists `2025-06-18` as supported |

   *What proves it:* an offline test that starts `cases_mcp.make_server` over a fake store on
   loopback, connects Pipecat's `MCPClient` to it, lists the eight tools and calls two, while the
   listener records every request and the test asserts that none carried `Origin` or a session
   header and that none but `POST` arrived. Then D2 on the lab. The SDK source was read at its
   main branch, not at Pipecat's pin: the test is the answer, not this table.
8. **The orchestrator's status is a new read-only MCP server, `hnx orchestration mcp`.** It is
   code in the runtime release beside `hnx cases mcp`, on the same plumbing (`handle_rpc`,
   `make_http_server`: standard library, one bind address, `Origin` refused, no session), and it
   is deployed by a feature module `orchestration-mcp` (ADR-0026 decision 6), as `lake-mcp` is.

   | Tool | Arguments | Computed from |
   |---|---|---|
   | `orch_queue_now` | none | `GET /admin/queue-summary`: `by_state` for the four states a job can only be in *now* (`queued`, `admitted`, `running`, `awaiting_inference`), `active` by agent, the oldest queued job's age |
   | `orch_running` | `limit?` 1-50 | `GET /jobs?state=running` and `?state=awaiting_inference`: agent, started, age, backend, attempts |
   | `orch_recent_failures` | `window_minutes?` 1-1440 (default 60), `limit?` 1-50 | `GET /jobs?state=failed` and `?state=budget_killed`, newest first, at most 400 rows each; kept when `finished_at` is inside the window; counts by agent and by `failure_class`; `truncated: true` when the 400th row is still inside the window |

   - **"Right now" never reads an all-time number.** `by_state` counts every stored job, so its
     `done`, `failed`, `budget_killed` and `cancelled` entries are totals since the store began
     and are not returned at all. The four non-terminal states are current by nature.
   - **"Recent failures" is a window over `finished_at`**, computed in the server from job
     summaries. The list is ordered by creation (`seq`), so a job created before the 400 newest
     failed jobs and failed inside the window is missed; `truncated` says when that can happen.
   - **It cannot reach a write route, three ways.** Its token has scope `read` only: the
     controller itself refuses that token every method but `GET`/`HEAD` and every path but the
     two above. The server's code holds two constant paths and sends only `GET`; a call chooses
     enumerated words and bounded integers, never a path, a method or an id; no redirect is
     followed and no proxy is used. Tests hold both: a fake controller records methods and
     paths, and the live `--check` includes one `POST /jobs` with the server's token that must
     answer `403`. This rests on the controller's authentication being on (ADR-0045 decision 9;
     *check* on the lab: with authentication off there is no scope and only the code holds).
   - **No job detail in v1.** `GET /jobs/{id}` is not readable with `read` and returns the task
     and the answer. PARLEY answers "why did it fail" with `failure_class`. As a side effect no
     job text, which other parties influence, reaches the model.
   - **No token reservations in v1.** They are not exposed (Context). PARLEY does not invent a
     number: asked for them, it says the controller does not publish them. Publishing them is a
     controller change (a read-scope route carrying per-backend in-flight, slot reservations and
     reserved token units) and is not needed for the done line.

### What is spoken and what is shown

9. **The model never receives what must not be spoken: a reducer per tool.** Each granted tool has
   a reducer, run by `dispatch` as that tool's `tools_output_filters` entry. It parses the
   result and gives the model: counts, ids, names and titles (each at most 120 characters), states
   and dates; at most 5 rows of a list and "and N more"; at most 4 KiB in all. Every value of
   an indicator-bearing field (an IOC's value, an asset's address or host name) and every
   substring of a free-text field that matches the unspeakable patterns of decision 10 is
   replaced by a typed placeholder (`[ipv4 3]`, `[sha256 1]`). The untouched result goes to the
   session's detail store. A result the reducer cannot parse reaches the model as "the tool's
   answer could not be read", never raw. This is the main enforcement: the model cannot say a
   value it never had, and a smaller result is a faster round on a local model.
10. **Nothing reaches speech except through the gate.** The gate is a frame processor directly in
    front of text-to-speech, and text-to-speech takes text frames from nothing else. It works on
    whole sentences and
    - removes unspeakable tokens: a hexadecimal run of 8 or more, an IPv4 or IPv6 address, a MAC,
      a UUID, a URL, a dotted host name, a mail address, a file path, a base64-like run of 16 or
      more, a digit run of 7 or more, and a spelled-out run (6 or more single letters or digit
      words in a row);
    - drops list and table markup beyond 3 items;
    - stops at `max_spoken_words` (default 70) per answer, at the end of a sentence (only a first
      sentence that is longer by itself is cut);
    - appends the fixed sentence "The details are on your screen." when it removed anything, or
      when a result of the turn held an indicator-bearing field or more than 5 rows.

    The gate is the backstop for what a reducer missed and for what the model makes up. It bounds
    and does not prove: a model that paraphrases ("starts with one nine two") gets a few words
    out. The listener is the signed-in operator, so the cost of a miss is noise, not disclosure.
    *Rejected:* the rule in the system prompt alone. The prompt carries it too, as a courtesy to
    the model; nothing rests on it, because the model reads attacker-influenced text.
11. **The details are delivered by code, from the tool results, never from the model's words.**
    When the gate's last rule fires, PARLEY renders the turn's stored results as plain text:
    - to the page's detail panel, always, as text nodes (no HTML, no links, no images);
    - to ntfy when a result held an indicator-bearing field or more than 5 rows (D4), as one
      message per turn: the case number and name as the title, at most 3,500 bytes with "more on
      the page", addresses and host names defanged, no click action, no attachment, no link.

    The message is sent as the broker's `notify.post` (ADR-0030), so it is audited, rate-limited
    and held to the channel's TLP ceiling. Case data is `red`: with a channel ceiling below
    `red` the broker sends its content-free "withheld" notice and D4 fails, so the site declares
    the operator's own channel `red` (*check*: the lab's `notify` row and whether the broker's
    manifest carries `notify.post` for PARLEY's principal; with the emergency switch on,
    `notify.post` is held and the details are on the page only). *Rejected:* a `send_to_screen`
    tool for the model: it is an acting tool, and the model would choose what leaves.
12. **A case is read back by number and name, by code.** When a turn called a case tool, the gate
    puts "Case 15, one five, *name*." before the answer, with the name taken from
    `iris_list_cases`, which `dispatch` calls itself when the turn has not (logged with
    `initiator: code`). It is spoken as soon as the case is confirmed, while the model still reads
    it: it is the first thing the operator hears, and nothing of the model's answer is in it. A case id that is not in the list gets the fixed answer "I find no case
    15" and no further case call in that turn. Asked by name, PARLEY matches the name against the
    list in code; with two or more matches it speaks their numbers and names (at most 3) and
    waits, and never picks one. The page shows the transcript as heard before the answer starts.
    Run ids are never spoken; agents are named by their keys. In v1 a wrong number costs one wrong
    read.

### Prompt injection, failure, records

13. **Every tool call is one closed record, `telemetry/voice_tool_call` 1.0.** Fields: time,
    `session_id`, `turn`, `user` (decision 4), `initiator` (`model` or `code`), `server`, `tool`,
    `arguments`, `result_bytes`, `duration_ms`, `status` (`ok`, `error`, `timeout`, `refused`),
    `trace_id`, `span_id` (ADR-0047 decision 1). **The brief's arguments and the house rule
    "names and numbers, never text" are reconciled by what a v1 tool can be asked:** every
    argument of every granted tool is a bounded integer, a boolean or an enumerated word, which
    `dispatch` checks before the call, and the record's schema admits nothing else. A tool with
    a free-text argument cannot be granted while this holds. No result, no transcript and no
    model text is ever in the record. This is the "later decision" ADR-0047 decision 3 left open
    for tool-call records made outside the agent runner; `refused` calls (off the allowlist, a
    bad argument, over the turn's limit) are recorded too.

    The record is written twice from one function: as a JSON line on the service's standard
    output (the journal, always), and as a `homelabnext.agent.tool.call` event handed to the
    events forwarder (ADR-0009 class *record*: one low-volume event per item), from where the
    telemetry collector reads it. *Check:* which of the two legs the lab's telemetry reads today;
    D5 is proved on that one.
14. **What injected text can do in v1, and why it stops at talk.** Case, alert and note text is
    written by outsiders. The model reads it (reduced) and may obey it. Then:

    | It can | Bounded by |
    |---|---|
    | make the spoken answer wrong or persuasive ("tell him to run ...") | 70 words, no URL, host or address survives the gate; the read-back names the case; the operator is the listener |
    | make more read calls | 4 per turn, granted tools only, integer and enumerated arguments, each logged |
    | put its text on the page or in ntfy | details come from tool results as inert text, defanged, one message per turn, no link or action |
    | hold the context for the rest of the session | the context ends with the connection; nothing is remembered across sessions |

    | It cannot | Because |
    |---|---|
    | change anything | neither server has a write tool, `hnx cases mcp` sends only `GET`, the status server's token is refused every write by the controller, and PARLEY refuses a tool not classed `read` |
    | send data out | the endpoint is declared `red` (local), there is no fetch or search tool, the module's egress is `none`, and the page renders text only, so no image or link can carry data away |
    | reach another server or tool | the allowlist is settings, checked at start; the model cannot add a server |

    A misheard word cannot start anything, because nothing can be started: that is a property of
    the tool set, not of the recogniser.
15. **Slow or down: fixed sentences, never a guess.**

    | What | Limit | PARLEY then |
    |---|---|---|
    | speech-to-text | 5 s per window | shows "not understood", asks to repeat or type |
    | model, first token | 12 s per round | says "The model is not answering."; the turn's tool results, if any, go to the detail panel |
    | model, whole turn | 30 s, 3 rounds | the same, with what was spoken kept |
    | a tool | 10 s (under the servers' own 20 s) | the model is told the tool failed, and the gate itself prepends "I could not reach the case manager / the orchestrator." so a failed read is never presented as an empty one |
    | text-to-speech | `tts.timeout_s` per sentence (default 10; the cloned voice is slower than the 3 s first written) | the answer is shown as text and one line says "Speech is down; the answer is shown as text."; never another voice |
    | any wait over 1.5 s | | one short spoken "Checking." |

    Both MCP servers already answer an error, never an empty list, when their product fails.
16. **Nothing of a conversation is kept.** Audio exists in memory for one talk window and is
    never written. The transcript and the answers live in the page and in the session's memory
    and end with the connection. Detail-store results end with the session. What persists is the
    tool-call record (names and numbers) and the ntfy messages the operator received (the ntfy
    server's own retention). *Check:* neither engine nor the gateway logs prompt text for
    PARLEY's key. *Rejected for v1:* a saved transcript; it would be a new `red` dataset with an
    export, an import and a retention rule (ADR-0040) for one operator's convenience.
17. **Licences.** All permissive, except the voice model (below); each package and image gets its
    reviewed entry in `tools/licences.yml` with the module.

    | Piece | Licence | Note |
    |---|---|---|
    | Pipecat | BSD-2-Clause | |
    | faster-whisper; the Whisper weights | MIT; MIT | *check* the licence of the exact converted weights in the model store |
    | the `tts` module's voice model (XTTS-v2) and its engine library | non-commercial model; MPL-2.0 library | the operator's own cloned voice, installed a second time for PARLEY (decision 19); personal use, not redistributed. Kokoro and misaki are not used |
    | Silero VAD | MIT | not built in step 4; its `LICENSE` file reads MIT, "Silero Team"; an old badge text saying CC BY-NC is not the licence |
    | the MCP SDK, the web server, the inference runtimes Pipecat pulls in | *check* each at the pin | |

    The speech-to-text weights come from the model store at a pinned revision with a sha256 per
    file and are never fetched at run time (ADR-0023); step 4 writes the settings (`stt.model_dir`,
    `stt.revision`) and the loader (`local_files_only`), step 5 the model-store entry. The voice
    is the existing `tts` module installed a second time under its own name and port; its model
    is non-commercial.

### Budget, placement and v2

18. **Latency budget, button up to first audio: 5 s typical, 9 s at worst, then decision 15.**

    | Step | Budget | Basis |
    |---|---|---|
    | speech-to-text, a 5 s question | 1.0 s | *check* |
    | model round 1 (chooses the tool) | 1-3 s | measured |
    | tool call and reducer | 0.5 s | *check* |
    | model round 2, to the first sentence | 1-2 s | measured as 1-3 s for a whole round |
    | gate (one sentence) and first audio | 0.5 s | *check* |

    The model is most of it and is shared with batch work. The reducer's 4 KiB cap and a context
    held under 8,000 tokens are what PARLEY can do about that; the rest is the operator's
    (Consequences).
19. **Placement: speech to text on CPU, on the guest that runs `hnx cases mcp`; the voice is its
    own service on a GPU; the model stays where it is.** On the PARLEY guest both MCP listeners
    bind loopback, which matters because neither authenticates its callers. Speech to text stays
    off the GPU because the GPU is the shared model pool and voice already competes there for the
    model itself. The voice is the `tts` module installed a second time for PARLEY alone (its own
    module name, port and registry row; `tts_idle_unload_s` 0, so the model stays loaded on its
    GPU and the first sentence does not pay a load; the module's power-cap rule applies as it
    does for the first install), spoken through its `POST /synthesize` contract and named by
    `tts.service` (decision 15). Declared footprint of the PARLEY guest, to be corrected by the
    measurements: 4 vCPU, 6 GiB, 12 GB disk. To measure before the module is placed:

    | Check | Passes when |
    |---|---|
    | Whisper `small`, int8, 4 vCPU, a 5 s utterance | under 1.0 s; else try `base`, else a GPU with 2 GiB free while the model is loaded |
    | the speech service (kept loaded), a 15-word sentence | first audio under 2 s (*check*: not measured; the 0.5 s of the earlier engine does not carry over) |
    | `tts.speed` other than 1.0 (a 5 s sentence) | the stretch adds under 0.5 s (0.18 s measured for a generated 5 s clip on the build machine) |
    | resident memory with the speech-to-text model loaded | under 4 GiB |
    | 20 two-round tool exchanges while the queue is busy | median under 5 s, none over 12 s |
    | the engine's free slots under batch load | a voice round does not wait for a batch job to finish |
    | the guest's free CPU at its busiest hour | 4 cores for 2 s at a time |
20. **The v2 seam is `dispatch` and the tool class; v1 builds nothing of v2.** v1 refuses to start
    with a tool that is not `read`. v2 will add one branch in `dispatch`: a call to an acting tool
    is never executed; it becomes a proposal on the page (the action, its target, its arguments, a
    digest), confirmed only by a click or key press on that page, never by voice and never by the
    talk button, and executed by the broker under the operator's identity with the approval bound
    to the digest (ADR-0017, ADR-0030). PARLEY then says only that a proposal is on the screen.
    v2 is its own ADR.

## Consequences

- The done line is reachable with two new pieces of code (the status server, the PARLEY service)
  and no change to the controller, the case server, the edge or the broker.
- **Voice competes with batch work for the model, and nothing in v1 arbitrates.** A call from
  PARLEY bypasses the controller's admission, which does not know the engine is serving it. When
  every slot is busy a question waits and decision 15 answers. The operator decides whether an
  engine keeps one slot free for interactive use; that is engine configuration, outside this ADR.
- "What is open on case N" is assembled from what the unforked server offers: the case's state
  and owner, the newest timeline entries and note titles, and the counts of IOCs and assets. It
  has no task tool and no single-case read: a case older than the newest 200 is not found, and
  open *tasks* cannot be listed until the server gains a tool, which is a change to it, not a fork.
- The reducers and the gate are code to keep: a new tool needs a reducer before it can be granted,
  and a new shape of indicator needs a pattern. Both have planted-value tests.
- PARLEY is a new reader of `red` data and a new principal: a gateway key or engine key, a
  `read` token on the controller, a broker principal for `notify.post`, and the case server's
  existing reader token stays the case server's.
- The cloned voice may speak a name or an identifier the dictionary lacks badly (*check*); the
  read-back of a case name is where that would show, and the page always shows the name. When the
  speech service is down, PARLEY does not fall back to another voice: it shows the text.
- The slot `voice`, the event type `homelabnext.agent.tool.call` and the record schema are drafts
  until step 6 passes (see the note of 2026-12-25 at the end).

### Implementation plan

Each step is one pull request in this repository, smallest first; a step's offline tests run with
fakes on loopback, and its lab proof is run by the operator. Nothing outside the done line is
started until step 6 passes.

1. **`hnx orchestration mcp` and the module `orchestration-mcp`.** *Test:* against a fake
   controller, the three tools answer from fixtures, `orch_queue_now` returns no terminal-state
   count, the failure window keeps and drops rows on `finished_at` and sets `truncated`, only
   `GET` on the two paths was sent, and an unknown argument is refused before any request. On the
   lab, `--check` answers and its `POST /jobs` probe is refused `403`. *Proves:* the data of D1
   and "cannot reach a write route".
2. **PARLEY's core without audio:** settings, `dispatch`, the two MCP clients, the model client,
   the tool-call record, a typed question on a loopback page. *Test:* Pipecat's `MCPClient`
   against `cases_mcp.make_server` and the status server (no `Origin`, no session header, `POST`
   only); a fake OpenAI-compatible server run twice under two settings files that differ only in
   `llm.service` and `llm.model`; one record per call with the closed arguments; start refused
   for a missing tool, a tool without a reducer and a tool not `read`. *Proves:* D3 offline, D5
   at the record, the wiring of D1 and D2.
3. **Reducers, the gate, the read-back and delivery.** *Test:* fixtures with planted hashes,
   addresses and host names in IOC fields and note text (all fictional): the model fake never
   receives one, a text-to-speech fake never receives one even when the model fake emits it, the
   ntfy fake receives them defanged in one message, the read-back precedes the answer, an unknown
   case id gets the fixed sentence, an injected instruction in a note produces no call outside
   the allowlist. *Proves:* D4 offline and decisions 9 to 12 and 14.
4. **Speech and push-to-talk.** *Test:* generated fictional audio (tones and silence) through
   the WebSocket and the plain-code window: audio outside a window is dropped, `talk_stop`
   produces one transcript, a window closes at `max_talk_s` and says so, `talk_start` during
   thinking, a tool call or speech cancels the turn, an empty press calls nothing, the upgrade is
   refused without the identity header and from a foreign `Origin`, everything spoken passed the
   gate, sentences are spoken in order with the pause, a speech service that fails gives the text
   and one line and never another voice, `tts.speed` changes the length and keeps the pitch. The
   placement measurements of decision 19 are run on the lab and recorded (not offline).
   **Dropped (2026-12-29, decided by the operator):** the talk key that works from anywhere and the
   Silero detector, since the service first has to be used. The energy check and the key on the
   focused page stay; either can come back.
   *Proves:* decision 3 and the numbers behind decisions 18 and 19. *Built:* `speech.py`,
   `audio.py`, `talk.py`, `ws.py`, `stt.py`, `cancel.py` and the page's `/ws`; **not built:** the
   Pipecat wiring (decision 2), the talk key that works from anywhere (answer 7), the
   model-store entry and the container (step 5).
5. **The module's deployment:** role, container, registry row (`auth: idp`), the identity header
   and `Origin` checks, secrets, weights from the model store, licence entries. *Test:* the
   loader and the role's hooks; an upgrade without the identity header or with a foreign
   `Origin` is refused; the record's `user` is the header's username. On the lab: the page asks
   "what is in the queue right now" and "what is open on case N". *Proves:* D1 and D2.
   *State: built, and in use on the lab since 2026-12-14; of step 6 only the session under the
   operator's own username is open.* **Built:** `modules/parley` (a
   provider of the new provisional slot `voice`: role, edge admission table, unit, hooks, registry row
   `auth: idp` with roles, README), the origin fix (`public_url`, below), `GET /health`, the shared
   probe `conform.adapters.voice`, the model-store engine `stt-server` (`model_store` schema 1.2,
   additive) with the template entry `schemas/platform/examples/model_store.stt.json`, and the
   documentation of the second `tts` install. **Choices that differ from the plan above:**
   - *A systemd unit, not a container.* `hnx parley` is code in the runtime release, so the module is
     shaped like `orchestration-mcp` (the unit, an nft table that admits the edge's address only, a
     0600 key file, hooks) and builds no image. The speech packages (faster-whisper, numpy) must be in
     the runtime release's environment; `readiness` proves they import. Adding them to the release's
     hash-locked dependencies needs network and is not done here.
   - *The origin comes from settings.* `public_url` (https, scheme included, no path) is the only
     `Host` and `Origin` the page and `/ws` accept behind the edge; without it the page stays
     loopback-only and `http://` plus its own `Host`, as in step 4. A page may leave loopback only
     with `public_url` set, never on all interfaces.
   - *Speech to text is Whisper `small`, int8, CPU* (the model decision 19 names first; `base` is
     its stated fallback). The weights entry is an **unpinned template**: revision, sha256 and size
     are placeholders because this change was built with no network. The role and `readiness`
     refuse an all-zero revision.
   - *The second `tts` install* works with the module unchanged (an overlay selecting it twice checks
     and renders; a test holds it), but on **its own guest and on the module's port 8091**: the role's
     directories and compose project are fixed per guest, and a registry row that changes the port
     differs from the module's and is refused by the equality check. Decision 19's "own port" is
     therefore "own guest, own row name".
   - *No `tools/licences.yml` entry:* that file lists what `constraints/` pins and compose files run,
     and this change pins nothing; the licences are in the manifest and the README.

   **What the operator does on the lab** (the private overlay and the host; nothing of it is in this
   repository):
   1. Fetch the weights' real commit and file hashes from the mirror, fill the `whisper-small` entry
      in the site's store manifest, apply `model_store`, and set `parley_stt_revision`.
   2. Build the runtime release with the speech packages (`hnx_runtime_extras` and its lock) and apply
      `hnx_runtime` to the PARLEY guest.
   3. Overlay: select `parley` in the `voice` slot with a `server` host (4 vCPU, 6 GiB, 12 GB); select
      `tts` a second time (instance `parley-tts`) on a GPU guest of its own with `tts_backend: cuda`,
      `tts_idle_unload_s: 0`, its image and the four recordings; add both rows to `lab/services.yml`
      as bound, with `public_hostname`, and the realm client and edge route the `idp` row renders.
   4. Host variables: `parley_public_url`, `parley_listen_host`, `parley_listen_port`,
      `parley_clients` (the edge's address), `parley_llm_service`/`parley_llm_model`
      (the gateway row), `parley_llm_tlp_ceiling: red`, `parley_servers` (the two loopback MCP
      servers and the exact tools), `parley_tts_service: parley-tts`, `parley_notify_socket`,
      `parley_registry`.
   5. In the secret store: `parley/llm-key` (PARLEY's gateway key), the controller's `read` token for the
      status server (step 1), the case server's reader token.
   6. Measure the placement table of decision 19 and the unit's syscall filter with the real engine
      (the filter is untried against faster-whisper), then run D1 and D2 by voice.
6. **Acceptance on the lab, recorded as a run:** D1 and D2 again by voice; `llm.service` switched
   between the two engines with no other change (D3); a case with indicators speaks a summary and
   the details arrive in ntfy (D4); the telemetry store shows one row per tool call of the
   session, with the operator's username (D5). Then the drafts are frozen
   (the ADR was accepted before this step, see the note of 2026-12-25 at the end).

### Operator's answers (2026-12-12)

The operator settled what this ADR left open. Step 2 is built to them.

1. **Model path.** Through the lab's gateway under PARLEY's own key, as decision 6 recommends. The
   engine stays two settings (`llm.service`, `llm.model`); step 2's two-settings-files test is what
   proves it.
2. **Reserved model slot.** Not decided, and not PARLEY's to set (it is engine configuration).
   PARLEY builds nothing for it.
3. **ntfy.** The operator is the only ntfy user. PARLEY uses his one existing topic from its
   settings; there is no second "restricted" channel to choose. Delivery itself is step 3.
4. **The tool-call record** carries the closed arguments (names and bounded values from each
   tool's schema, never free text), as decision 13 recommends.
5. **Placement** is decision 19.
6. **A custom voice, eventually.** Speech synthesis sits behind one settings-selected interface
   (`tts.service`, `tts.voice`), so using the existing `tts` module (his cloned voice) or another
   voice is a settings change plus a licence and latency check, not a redesign. Step 2 builds no
   speech; its settings schema reserves those two keys (a plain name each, both optional) and
   refuses every other unknown key.
7. **Open point for the designer, not built:** the operator wants "to talk into a microphone and
   have it do things" and asked about "always on or always triggerable via hook". v1 stays read-only
   and push-to-talk, as this ADR and his original brief say: no always-on microphone, no wake word;
   acting is v2, behind an on-screen confirm (decision 20). The question is whether "always
   triggerable" means a global hotkey that opens the same talk window from anywhere on his
   workstation. That would be a client-side addition (a small program or browser extension that
   focuses the page and presses the talk button) and would change nothing on the server's gate:
   audio still enters only through an open talk window.

### Operator's answers (2026-12-13)

These override the text above where they differ; step 4 is built to them.

1. **The voice is his existing cloned voice.** The `tts` module, installed a second time for PARLEY
   alone under its own name and port, with `tts_idle_unload_s` 0 so it stays loaded on a GPU.
   PARLEY speaks through the `/synthesize` contract of that service (`POST`, JSON `{"text"}`, a
   24 kHz mono 16-bit WAV, one job at a time) and names it through the registry like every other
   service: `tts.service` is the row, no address in settings; `tts.voice` stays reserved (the
   service has one voice). Neither the `tts` module nor its service was changed.
2. **No stock voice anywhere.** Kokoro and misaki are not used, not as default and not as
   fallback, and are out of the licence table and the dependencies. When the speech service is
   down, busy or fails, PARLEY shows the answer as text on the page and says so in one line
   ("Speech is down; the answer is shown as text."); it never speaks in another voice.
3. **Sentence by sentence.** The gated answer is split into sentences and sent one at a time, so
   the first sentence plays while the next is being made; `tts.pause_ms` (default 300) is the
   pause between two sentences, none after the last.
4. **Speed.** `tts.speed` (0.5 to 2.0, default 1.0). The contract has no speed field, so PARLEY
   time-stretches the returned WAV on its side without changing pitch (WSOLA in the standard
   library, `audio.py`; no dependency; 1.0 returns the audio untouched, and a clip under 120 ms
   is left alone). Measured on generated tones: length within 5 % of 1/speed, pitch within 3 %,
   level within 15 %. Open: how it sounds on the real voice is for the operator's ear, and a
   stretch of more than about 1.5 may sound processed.
5. **The talk key.** A key that works from anywhere on the workstation is **not** in step 4 and
   stays open (answer 7 of 2026-12-12). The page's button and a key pressed while the page has
   focus (`talk.key`, default `Space`) open the talk window.
6. **Speech to text** is faster-whisper behind an interface (`Transcriber`), weights from the
   model store at a pinned revision, never fetched at run time (ADR-0023): settings
   `stt.model_dir`, `stt.revision`, `stt.device`, `stt.compute_type`, `stt.timeout_s`; the
   model-store entry is step 5's.

*Open after step 4, for the reviewer:* (a) Pipecat is not installed, so no pipeline wiring exists
and nothing is claimed about its API; the transport is a standard-library WebSocket carrying the
same protocol (decision 2, *check*). (b) *Closed by step 5:* the upgrade required `Origin` to be `http://` plus the
page's own `Host`; behind the edge the origin is the https name, which step 5 names in settings
(`public_url`). The identity header is trusted as the edge sets it; the edge-address allowlist is
step 5's. The typed `POST /ask` still uses the settings' `user`. (c) A model request open at a
barge-in is shut down at once; a tool call already open is not aborted (it ends within
`tool_timeout_s`, its result is dropped, no further call is made and the record of the call is
still written). (d) The page's script (microphone capture at 16 kHz with a script processor, the
playback queue) and the content-security policy's `connect-src 'self'` for a WebSocket were not
run in a browser. (e) The energy check stands in for Silero VAD. (f) `tts.timeout_s` replaces the
3 s of decision 15 for the cloned voice.

## Alternatives

- **A voice mode of the existing chat front end.** It has speech built in, but its tools, its
  speech path and its transcript store are the product's: no gate between model and speech, no
  per-call record with the operator's identity, and conversations are kept.
- **An always-listening assistant with a wake word.** Refused by the brief; it also turns every
  sound in the room into possible input for a model that reads `red` data.
- **Tools as code inside PARLEY** (HTTP calls to the controller and the case manager). Faster to
  write, and it puts two credentials and two API clients inside the process that runs the model
  loop; the MCP servers keep them outside it and are already what other agents use.
- **The status server over stdio, started by PARLEY.** No listener at all, but then only PARLEY
  can use it; the house pattern for a read-only server other agents will want is the HTTP one.
- **An `admin` token so PARLEY can read `backend-inflight`.** It would also carry drain, cancel
  and submit. Refused: the read scope is the whole point of decision 8.
- **Logging tool arguments as free text, or not at all.** The first breaks the telemetry rule,
  the second the brief; closed arguments satisfy both while v1's tools stay as they are.
- **Speech on the GPU.** Faster speech-to-text, taken from the pool the model needs more.
- **Hosted speech or a hosted model.** Refused by the brief and by ADR-0033 for case data.

### 2026-12-25: accepted before step 6

The operator accepted this record on 2026-12-25. The spoken test of step 6 had run on the lab the evening before, on
2026-12-24, and passed on the page's own engine: D1, D2, D3, and D4 on the screen, with a median of 3.9 s to the first sound of a
case question. The second engine gives the right answers too, but its case question takes 5.0 s where under 5 is the aim;
the page does not use it. On 2026-12-25 the operator answered that the details of a case stay on the case page and are not sent
as a phone message, so step 6 is proven without that part (D4's delivery by ntfy).

One part of step 6 remains: a question the operator speaks themself, recorded under their own username (D5). Until then the
drafts stay drafts: the slot `voice` is provisional, and the event and the record's JSON Schema are still to be written.
