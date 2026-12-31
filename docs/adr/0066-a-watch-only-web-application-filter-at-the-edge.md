---
summary: A watch-only web-application filter behind the edge, as its own container with the OWASP rule set, not compiled into the edge image.
summary_of: outline:sha256:1d694f5502d4a45a
build: none
---
# ADR-0066: A watch-only web-application filter at the edge

- **Status:** accepted (by the operator, 2026-12-31)
- **Date:** 2026-12-25
- **Related:** ADR-0004 (role interface and capability groups), ADR-0040 (modules are replaceable by construction), module `caddy` README (why the edge is not rebuilt with extra modules), module `suricata` (where virtual-patch signatures live today)

## Context

A single reverse proxy terminates TLS for every externally reachable web service. Its routes, forward-auth check and TLS pairs are generated from a central service list. The image is upstream's, pinned by digest, and never rebuilt with plugins: there is no upstream build that includes extra modules the deployment could pin by digest, so the cost of compiling locally would be a bespoke build pipeline for a security-critical edge image. One previous module has that pipeline (its functionality has no sealed upstream image); the edge does not.

The externally reachable surface is small and enumerated: only the services the central list names are reachable from outside. The attacker profile the WAF is for is not a targeted human. It is **automated, agentic traffic** — bots and model-driven agents that probe newly disclosed vulnerabilities within hours, iterate variants faster than a human reviewer could, read advisories themselves, and do not respect rate limits or robots.txt. A small surface does not lower this pressure: every service on the list becomes a candidate the moment it appears, and the pressure is now also on paths that look like other people's software (`/.env`, `/.git`, admin panels) whether or not those paths exist on this deployment.

Three forces call for a filter on HTTP:

1. **Virtual-patch window.** When a confirmed-in-the-wild exploit targets an application on the list and no vendor fix has shipped, automated exploitation starts within hours of disclosure; a signature-based block at the HTTP layer is the only tool that closes the window before the fix lands. A network-flow sensor already runs beside the edge, but it does not reassemble HTTP semantics (parameters, headers, path normalisation, cookie fields) and so misses the shape of most web exploits.
2. **A known-bad floor.** Mature open-source rule sets (the OWASP Core Rule Set) cover SQL injection, path traversal, server-side template injection, deserialisation and a long tail of per-application virtual-patch rules. These are exactly the classes an unattended agentic probe exercises first. None of this is on the HTTP path today.
3. **A second log, shaped for agent traffic.** The edge already writes access logs that reach the SIEM. A filter adds a second stream of events with the rule that fired and the request snapshot. Agentic traffic has a shape (volume, path mix, timing) a request-by-request access log does not expose on its own; the filter's event stream turns that shape into countable signal. Stock detection rules for this stream exist in the SIEM distribution already.

Two forces push back:

4. **False blocks are visible.** The edge serves a small, named human audience, including mobile applications. A rule that blocks a legitimate request takes a site down for that user, immediately and without a rolling window. Any rule that blocks must be earned.
5. **Any new piece on the request path is a new piece to pin, run, update and observe.** The edge's value is its narrow surface and its pinned image; a filter adds hops, a daemon, a second rule-set, and a second place to misconfigure.

These forces have one more constraint: the edge image is not rebuilt. So the filter cannot be a plugin compiled into the proxy.

## Decision

1. **Add a web-application filter on the HTTP request path, behind the edge** (the edge terminates TLS and forwards cleartext to the filter; the filter forwards to the backend). The filter runs as its own container image, with its own digest pin and its own module. The edge image is not modified.
2. **Use the Core Rule Set engine that has an open, OCI-published image under an active community project**, so the image can be digest-pinned the same way every other container on the deployment is pinned. The engine must evaluate the rule set the SIEM's stock detection rules already understand.
3. **Start in watch-only (detection) mode.** For a settle period after each new rule-set version, the filter logs events but does not interrupt a request. The settle period is named explicitly in the module (not a soft default), restarts on every rule-set bump, and ends only by an operator-approved state change.
4. **Promote rules to block one bucket at a time**, by severity tier and then by rule family (for example: critical path-traversal first, generic protocol enforcement later). A promotion is a proposed change, not a live toggle; the proposed→approved path is the same as every other guarded write on the deployment.
5. **The filter writes two things, shaped for privacy.** A per-request record goes into the decision log **only for requests on which a rule fired**. Every other request is counted, not recorded one by one — the filter emits per-site traffic counts and a rule-tag histogram as metrics, which is all the SIEM needs to see the shape of agent traffic without seeing anyone's queries. For a recorded request the log carries the method and the **path without its query string**, the rule that fired, the action taken, and a **matched-parameter name**. The parameter value, the request body, and header values are **not** written by default; a per-rule opt-in may copy a bounded value snippet when a specific rule needs one. **Pages whose purpose is to receive a user's typed input — search, sign-in, and any route the central service list marks as such — never receive that opt-in**: their inputs are what users type, not what the filter should keep.
6. **The filter has one route out** (to the backend behind it) and no other outbound connections. Its container is read-only except for its log sink.
7. **A bypass is documented, auditable and timed.** The operator can set a per-site `filter: off` for a named window; the decision log records the bypass and the window ends automatically. There is no global bypass.
8. **The edge is the authority on reachability, not the filter.** The edge runs a health check against the filter's listener; if the filter's container is down or its health check fails, the edge **passes by the filter and talks to the backend directly**, and raises a filter-down alert on the same channel as any other guarded-service outage. A request path's availability never depends on the filter's health.
9. **The watch-only trial starts on one unimportant site, not the full service list.** One site is routed through the filter first, its decision log read for a named settle period, and only then is the next site added. A deliberate filter-down event is exercised during this rollout to prove the edge's bypass works before the trial expands.

## Consequences

Easier:
- Virtual-patching has a place to go that matches the shape of most web exploits.
- The SIEM gets a second event stream at the HTTP layer. Stock rules for this stream exist on day one.
- The edge image stays as it is (upstream-only, pinned-only). No bespoke build pipeline for a security-critical image.
- Promotion to block is explicit and reversible, with a named audit trail.

Harder:
- One more container on the request path: one more place to misconfigure, one more image to pin and bump, one more daemon to observe.
- Two TLS surfaces would be worse than one; this decision keeps it to one by terminating TLS at the edge and forwarding cleartext on a private network to the filter. The filter's inbound listener is not exposed outside that network.
- A rule-set bump has to start the settle period again. That cost is the point: no new version silently moves from alert to block.
- Access-log correlation needs a shared request id across edge, filter and backend. The edge already sets one; the filter must propagate it.
- The client address must be handed on by the edge (as a trusted-proxy header the filter reads, trusted only when the connection comes from the edge's own network). Without it every filter log line names the edge's address instead of the real client, and the alert stream loses its most useful axis against agentic traffic.
- Decision 8 means a filter that is down lets every request through. **Once any rule is in block mode, filter-down becomes a security alert, not only an availability one** — an attacker who can crash the filter has switched it off. The virtual patch of an exploited hole must therefore not be the only protection in front of a service; it is the fast tool during the window while the vendor fix lands, layered with the service's own hardening, not in place of it. A house that locks everybody out because one filter died would be the worse trade, which is why Decision 8 keeps the bypass — but the alert that follows it is treated as a security event once anything blocks.

Maintain:
- A per-site detection-to-block promotion ledger (what fires, how often, false-positive verdict).
- A pinned image digest for the filter, bumped the same way every other module's image is bumped.
- A tested rollback (set filter to pass-through and continue to log).

## Alternatives

**A. Compile the filter into the edge** (a Core-Rule-Set engine built as a plugin of the edge proxy). Rejected. The edge image is upstream's and pinned by digest; no upstream publishes a build with this plugin, so the deployment would own the build pipeline for a security-critical edge image. The one existing own-build module in this deployment is for a service whose upstream does not publish a sealed image; the edge is not that case. A single-process design is simpler at steady state, but the operational cost (edge-image provenance, build reproducibility, fleet-wide reload on rule-set bumps) outweighs the one-hop saving.

**B. Replace the edge with a different proxy that has the filter compiled in** (for example a service-mesh proxy that embeds the rule-set engine as a WASM filter). Rejected for now. It is the cleanest long-run shape, but it replaces a well-understood, narrowly-configured edge with a stack that has a much wider surface (control plane, xDS, certificates, policy). The move is a separate proposal; this ADR does not need it.

**C. Do nothing at the HTTP layer; keep relying on network-flow signatures and SIEM detection after the fact.** Rejected. The flow sensor cannot see most web exploits as such; SIEM detection is after-the-fact. This path leaves the virtual-patch window without a tool for the class of events it was invented for. It also leaves the OWASP Core Rule Set, which the SIEM distribution already has rules for, on the shelf.

**D. The older-generation engine as a library inside a side-car web server** (the engine the Core Rule Set was first written against; under the OWASP foundation since February 2024, latest release 3.0.19 on 2026-12-21). Rejected not because it is unmaintained — it is not — but because that engine is a **library, not a daemon**: standing it up as the filter means running a full web server (nginx or similar) as the side-car just to host it. That is a wider surface on the request path than a single-purpose WAF process, and it introduces a second reverse proxy whose own configuration can drift from what the WAF needs. The successor project is also under an open-source organisation (latest release 3.9.0, 2026-12-21, released within the same week), runs as a standalone daemon written in a memory-safe language, and consumes the same Core Rule Set, so there is no detection-side cost to the choice; the engine itself is picked in the follow-up module ADR.
