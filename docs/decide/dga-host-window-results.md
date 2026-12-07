---
summary: dga-host-window per-host DNS input, held-out goz+nymaim2 - count rule catches 25+ bursts, Qwen4 adds small ones, no false positives; no LoRA yet.
summary_of: outline:sha256:d9e05f3c8c70255e
---
# dga-host-window: results

The context-carrying successor of [dga-domain](dga-domain-results.md). One name such as
`smoke-prisoners.eu` does not tell an unseen word-list DGA from a real name (the v2 adapter caught
8.4 % of held-out nymaim2). What a host does over a window does: a DGA client asks for many
registered domains the network has never seen, and nearly all of them are NXDOMAIN. Question file:
`homelabnext/decide/questions/dga-host-window.yml` (v1, `draft`). Feature extractor:
`homelabnext/decide/dns_window.py`. Run 2026-12-07.

## Input

One host, one window (an hour in the eval), built by `window_state`:

| field | meaning |
|---|---|
| `host`, `window_s` | the client address and the window length |
| `queries`, `distinct_names`, `distinct_registered_domains` | volume (registered domain: last two labels, three under a ccSLD such as `co.uk`) |
| `nxdomain_rate` | share of queries answered NXDOMAIN |
| `nx_registered_domains` | registered domains no name under which resolved in the window |
| `new_registered_domains`, `new_nx_registered_domains` | against the registered domains any lab host queried before the window (null without a baseline); the second is the main signal |
| `newly_registered_domains` | matches in a newly-registered-domain feed (`cti.nrd`); null without one (null in the public eval) |
| `mean_label_entropy`, `tld_mix` | shape of the registered labels, top 8 TLDs |
| `single_label_nx`, `excluded` | Chrome's random intranet probes, `wpad`; reverse (`.arpa`), mDNS (`.local`), search-suffix (`.localdomain`) and the lab's own zones, counted but never treated as internet names |
| `sample` | up to 40 `{name, nx, new}`, new-and-NXDOMAIN first |

A serialised state is 2.6k characters at the median and 4.5k at most in the eval (about 1,100
tokens), inside the question's 2,048-token budget.

## Data source

- **Zeek `dns.log` from the mirror sensor**, as it lands in the lake: `soc.raw_archive` rows with
  `location = '/var/log/hnx-zeek/mirror/dns.log'` (the JSON line in `full_log`). Per-host
  attribution is the query's client address (`id.orig_h`); about 480k queries per 12 h.
- `soc.dns_activity` (the OCSF table the Vector mapping would fill from Zeek) was **empty** on
  2026-12-07, so it is not the source yet; the extractor takes the same fields from either.
- Not per-host: the resolver's own upstream queries (the most names), and clients
  behind a VLAN gateway's DNS forwarder, which collapse into the gateway. The windows
  leave them out. Hosts that query the resolver directly (the server VLAN, the workstation, the
  client VLAN's own resolver clients) are attributed.
- Pulled through the read-only lake MCP (500 rows and 60 s per statement, so paged by hour):
  2026-12-05 12:00Z to 2026-12-06 12:00Z, 22,141 (host, hour, name, rcode) rows, 54 client hosts,
  762 host-hour windows. The lake's raw archive was still draining a backlog, so nothing later than
  2026-12-06 12:20Z was there. The data stays in the private data directory (`dga/ctx/`).

What the lab's own benign traffic looks like in these features: blocked trackers return
NXDOMAIN (the resolver's blocklist), so a phone-like host querying ad and analytics names reached
18 new NXDOMAIN registered domains in one hour, the only real window over 15. Team Cymru's malware
hash lookups (`<sha1>.malware.hash.cymru.com`) are hash-shaped and NXDOMAIN but all under one
registered domain, so they count once.

## Public eval

Per-host windows from the real lab hours, with DGA bursts and benign stress traffic mixed in
(builder `dga/ctx/build_ctx.py`):

- **Time split**: the first 8 hours are only the novelty baseline; the next 8 are dev, the last 8
  test. Novelty rolls forward: a registered domain is new if no client queried it in an earlier hour.
- **DGA families**: dev uses cryptolocker and newgoz (Data Driven Security csv) and suppobox and
  gozi (re-implemented from the published algorithms); **test uses only goz and nymaim2**, both
  never in dev. Bursts of k = 3, 5, 10, 25 or 50 names, each NXDOMAIN with probability 0.95, half
  of them on top of a browsing burst (`dga+browsing`). nymaim2 has 2,000 generated names, fewer
  than the test windows need, so its names are reused across windows (never within one).
- **Benign groups**: every real window of the split (lab-server, lab-mgmt, lab-client-vlan,
  lab-workstation), and stress traffic added onto a real window: `browsing` (20-150 new real
  names, 3 % NXDOMAIN), `cdn-heavy` (20-100 hash-style cloud/CDN names), `dead-links` (3-15
  real 2014-era names, all NXDOMAIN: a crawler or feed reader hitting dead domains), and
  `chrome-probes` (3 random single-label NXDOMAIN). Benign pools are split by registered domain
  between dev and test.
- Sizes: dev 947 windows (400 DGA), test 1,065 (400 DGA: goz 200, nymaim2 200). The LLM runs use
  a 412-window stratified subsample of test (every family x k x group cell kept; 160 DGA).

Public bar (per window): dga recall >= 0.95, legit recall >= 0.99, macro-F1 >= 0.95, p95 <= 2 s.

### Results (test: goz and nymaim2 held out)

| candidate | items | dga recall | legit recall | macro-F1 | p50 / p95 ms | verdict |
|---|---:|---:|---:|---:|---|---|
| count rule: `new_nx_registered_domains >= 16` (threshold set on dev: smallest with dev FP <= 0.5 %) | 1,065 | 0.403 | 1.000 | 0.711 | - | fail: recall |
| the same rule on the LLM subsample | 412 | 0.406 | 1.000 | 0.710 | - | fail: recall |
| count rule at 5 (for the trade-off) | 1,065 | 0.845 | 0.847 | 0.839 | - | fail: FP (dead-links 84 %, browsing 18 %) |
| Qwen4 zero-shot (`main-reasoner`, chat via gateway) | 412 | 0.731 | 1.000 | 0.883 | 684 / 9,001 | fail: recall, p95 |
| Clef zero-shot (`fast-classifier`, `/v1/systemone` via gateway) | 412 | 0.878 | 0.861 | 0.863 | 8,831 / 16,406 | fail: FP, latency, errors (11 timeouts) |

By family (held out) and burst size:

| family / k | 3 | 5 | 10 | 25 | 50 |
|---|---:|---:|---:|---:|---:|
| goz, rule >= 16 | 0.00 | 0.00 | 0.03 | 1.00 | 1.00 |
| nymaim2, rule >= 16 | 0.00 | 0.00 | 0.00 | 1.00 | 1.00 |
| goz, Qwen4 | 0.44 | 0.50 | 0.88 | 1.00 | 1.00 |
| nymaim2, Qwen4 | 0.44 | 0.50 | 0.56 | 1.00 | 1.00 |
| goz, Clef | 0.69 | 0.88 | 0.94 | 1.00 | 1.00 |
| nymaim2, Clef | 0.44 | 0.81 | 0.88 | 1.00 | 0.94 |

By group: Qwen4 catches 0.975 of plain bursts and 0.487 of bursts mixed into browsing; it flagged
no benign window in any group (dead-links 38/38, browsing 38/38, every real lab window). Clef
catches more small bursts but buys them with false positives: it flags 35 of 38 dead-links windows
and 3 of 100 real lab windows, falls through (confidence < 0.8) on 37 % and timed out 11 times. The rule
at 16 flags no test benign window; on dev it flagged one real window (the tracker-blocking host)
and one dead-links window.

### What it means

- **The context input fixes the family problem.** nymaim2, which one name could not catch (8.4 %),
  is caught exactly as often as goz by every candidate here; per-family recall is the same within
  noise because the signal is the burst, not the name.
- **An LLM is not needed for big bursts.** A threshold on one count catches every window with 25
  or more DGA names, from any family, with no false positive in test, at no cost. That is the
  floor any model must beat.
- **An LLM helps with small bursts, and only Qwen4 so far.** Clef's extra recall is not usable at
  its false-positive rate (14 %, real lab windows included). Qwen4 zero-shot catches about half
  of 3- and 5-name bursts with no false positive, where the count rule catches none: it reads the
  sample names, so it can tell a dead link (`oldblog.com`) from `brave-summers.in`. It loses half
  of small bursts mixed into heavy browsing, and its p95 (9 s) is over the per-window bar, though
  an hourly batch per host would tolerate it.
- **Small bursts are the hard limit.** A host that asks for 3-5 DGA names an hour looks like a host
  that hits 3-5 dead links; nothing in this input separates them reliably.

## Decision: no LoRA yet

A LoRA is not trained for v1 of this question. The zero-shot results do not justify one yet: the
count rule already covers bursts of 25+, Qwen4 already has a zero false-positive rate, and the gap
left (small bursts inside heavy browsing) is first a prompt and sample question (dev families only:
for example rank the sample by name shape as well as new-and-NXDOMAIN). A LoRA trained on these
synthetic windows would also mostly learn the generator's mixing rules. Re-open it after the lab gold
set says whether real benign windows stay as clean as these.

## Lab gold set

Candidates for operator labelling, from the same 24 h: 300 real names, 75 per stratum
(common: >= 100 queries; rare: <= 2 queries, never NXDOMAIN; NXDOMAIN-heavy: >= half NXDOMAIN;
hash-like labels), each with the per-host window it appeared in (146 of 300 have one, in 35
distinct host-hours; the rest were seen only through the resolver or a gateway forwarder), scored
by the count rule and Qwen4. Offline labelling page (data embedded, progress in the browser, Export
writes JSONL), private, not in git.

Scores before labelling: Qwen4 calls all 35 windows legit, and the count rule flags none of them
(over all 762 lab windows of the day it flags one, the tracker-blocking host). So the set, once
labelled, measures false positives on real names; it holds no known DGA, and a real positive still
has to come from a sinkhole or threat-intel match, or a controlled DGA replay on a lab host.

## Data caveats

- 24 hours of one lab: real benign windows are labelled legit on the assumption that no lab host
  ran a DGA client that day (no window crossed the count rule in test; the one dev window over it
  is a tracker-blocking host).
- DGA bursts are injected, so the NXDOMAIN rate of DGA names (0.95) and their arrival in one window
  are assumptions about DGA clients, not measurements.
- `newly_registered_domains` is null throughout the public eval (no feed can say when a synthetic
  name was registered); the lab can fill it from `cti.nrd`.
- The Clef run used 4 concurrent calls (about 13:22-13:44Z) on a backend with 2 slots that
  production callers share: production fast-classifier calls timed out meanwhile, and Clef's own
  latency and 11 timeouts here include that self-inflicted queueing. A rerun of any Clef eval keeps
  one request in flight.
