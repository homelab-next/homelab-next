---
summary: dga-domain v1 public benchmarks - easy held-out family passed, word-list DGA and hex names failed; CMP contention measured.
summary_of: outline:sha256:a38244d729237ad2
---
# dga-domain: public-benchmark results

The first question measured on the public-benchmark tier of
[ADR-0055](../adr/0055-clef-decision-questions-and-distillation.md) (decision 11). Question file:
`homelabnext/decide/questions/dga-domain.yml` (v1, `draft`). Run 2026-12-06. A pass here says the
candidate is worth a lab gold set; it does not make the question live.

## Data

| | |
|---|---|
| DGA and legit names | Data Driven Security `legit-dga_domains.csv` (2014), CC BY-SA 4.0. Jacobs, J. and Rudis, B., Data Driven Security, October 2014 |
| Hard benign negatives | OpenDNS public-domain-lists, top 10k and random 10k samples, public domain |
| Cleaning | 1 malformed row dropped (an embedded newline); 6,164 OpenDNS names already in the DDS legit set dropped as duplicates; no label conflicts |
| Grouping | by registered domain (a ccSLD such as `.co.uk` keeps three labels); no registered domain is in two splits (asserted at build time) |
| Held-out family | **goz** (GameOver Zeus): every goz name is in test, none in train or val |
| Legit split | 80 / 10 / 10 by a hash of the registered domain |

| split | total | dga | legit | dga families | legit sources (dds / opendns-top / opendns-random) |
|---|---:|---:|---:|---|---|
| train | 116,888 | 40,769 | 76,119 | cryptolocker 30,858, newgoz 9,911 | 65,092 / 3,587 / 7,440 |
| val | 14,052 | 4,549 | 9,503 | cryptolocker 3,461, newgoz 1,088 | 8,109 / 457 / 937 |
| test | 16,821 | 7,346 | 9,475 | goz 7,346 (held out) | 8,060 / 439 / 976 |

Baselines ran on a 1,000-item subsample of test, stratified by label and source (437 dga, 479 dds
legit, 26 opendns-top, 58 opendns-random), because a live call costs about 1 s. The data stays in
the private data directory (`dga/`), not in git.

## Results (test, held-out goz family)

Public-benchmark bar: dga recall >= 0.95 (miss rate <= 0.05), legit recall >= 0.98 (false
positives <= 2 %), macro-F1 >= 0.95, p95 <= 500 ms, errors <= 1 %, >= 1,000 items.

| candidate | items | dga recall (miss) | legit FP rate | macro-F1 | fall-through (< 0.8 conf.) | p50 / p95 ms | verdict |
|---|---:|---:|---:|---:|---:|---|---|
| Clef zero-shot (`fast-classifier`, `/v1/systemone` via gateway) | 1,000 | 1.000 (0) | 4.26 % (24/563) | 0.976 | 43.5 % | 1,270 / 1,283 | fail: FP, latency |
| Qwen4 zero-shot (`main-reasoner`, chat + JSON via gateway) | 1,000 | 1.000 (0) | 2.31 % (13/563) | 0.987 | 23.1 % (self-reported) | 771 / 4,070 | fail: FP, latency |
| LoRA dga-domain-v1 on Qwen3-1.7B (5090, transformers) | 1,000 | 1.000 (0) | 0.00 % (0/563) | 1.000 | 0.0 % | 45 / 63 (batch 1) | **pass** |
| LoRA dga-domain-v1 on Qwen3-1.7B (5090, transformers) | 16,821 | 1.000 (0) | 0.03 % (3/9,475) | 0.9998 | 0.0 % | 45 / 63 (batch 1) | **pass** |
| LoRA dga-domain-v1, GGUF base f16 + `--lora` adapter f16, llama-server on CPU, one call at a time | 16,821 | 1.000 (0) | 0.03 % (3/9,475) | 0.9998 | 0.0 % | 161 / 217 | **pass** |

Val (14,052, seen families): LoRA dga recall 0.9998, legit recall 0.9995, macro-F1 0.9995.

The llama.cpp path (the one a `small-lora` server would run) gives exactly the same answers as
transformers: the same three errors, so the GGUF conversion of base and adapter is faithful. Its
latency is CPU-only (the workstation build loaded no CUDA backend) and was measured while Basalt
was serving again, so it is an upper bound; even so it is inside the 500 ms bar.

The LoRA's three false positives on test are transliterated Russian names
(`sekretuspehamlm.ru`, `svrdlvsk.ru`, `vkrugudruzei.ru`). Every zero-shot error is also a false
positive; no candidate missed a goz name.

## Training

- Base: Qwen/Qwen3-1.7B (Apache-2.0), bf16, LoRA r 16, alpha 32, dropout 0.05 on every attention
  and MLP projection (34.9 MB adapter as f16 GGUF).
- Objective: prompt `Question: <instructions>\nDomain: <name>\nAnswer:`, one answer token
  (` yes` = dga, ` no` = legit), full-vocabulary cross-entropy on that token; the confidence is the
  two-way softmax over the two tokens. Batch 64, lr 2e-4 cosine, AdamW.
- Early stop on the loss of a 4,000-item stratified val subsample, every 200 steps, patience 3:
  best at step 200 (12,800 examples), stopped at step 800. 206 s on the RTX 5090 (Unsloth Studio's
  torch 2.11 / transformers 5.5 / peft 0.18, plain transformers + peft, no Unsloth patching).
- Basalt (main-reasoner-4) was stopped for the window: 21:56 to 22:05 CST; the gateway served
  main-reasoner from the other deployments meanwhile.

## What this does and does not show

- The benchmark is easy. goz shares its shape with cryptolocker (long random lower-case labels,
  mostly `.ru`), so holding out the family tests less generalisation than the name suggests, and
  2014 Alexa-era legit names are cleaner than a resolver log. A word-list DGA (suppobox, matsnu)
  or a hex/CDN-heavy benign set would be a harder test. The false positives hint that the model
  leans on `.ru` plus an unpronounceable label.
- Both zero-shot models already catch every DGA name; what they lack is the false-positive budget
  and the latency. The LoRA fixes both on this distribution.
- None of this is a lab result. The lab's own long tail (CDN shards, hashes in hostnames, cloud
  labels) is the false-positive risk; the gold set from resolver names is owed before `eval`.

## Harder public test (2026-12-07): the v1 adapter does not generalise

A second public test of the kinds the first one lacked, built 2026-12-07:

- **Word-list DGA families, none of them in train or val**: suppobox (three word lists), gozi
  (four word lists) and nymaim2, 2,000 names each, generated over dates in 2015-2020 from the
  algorithms published at github.com/baderj/domain_generation_algorithms (GPL-2.0, commit
  `99092c75`). The algorithms were re-implemented in the builder script and only their word lists
  were read, so the names are the algorithms' output and none of the GPL code is copied into the
  benchmark. One generated name that is also in the legit pool was dropped. matsnu has no public
  reimplementation there, and UMUDGA's licence could not be confirmed from the Mendeley page, so
  neither is used.
- **Hex and CDN-shaped benign names**: 3,000 synthetic hostnames, 250 for each of 12 documented
  real naming shapes (EC2 public names, CloudFront distributions, API Gateway, ELB, S3 with account
  ids, Akamai edge, googlevideo, Azure Front Door, App Service with hash suffix, R2 account ids,
  Sentry ingest, safeframe hashes). They are legitimate by construction but synthetic, because no
  public source of real ones was reachable (crt.sh timed out). They test the hex-label failure
  mode, not real traffic.

| candidate | items | dga recall (word-list) | legit recall (hex/CDN) | macro-F1 | p50 / p95 ms |
|---|---:|---:|---:|---:|---|
| LoRA dga-domain-v1 (llama.cpp, CPU) | 9,000 | 0.014 | 0.700 | 0.202 | n/a (CPU, 8 parallel) |
| LoRA dga-domain-v1, the same 600-item stratified subsample | 600 | 0.020 | 0.723 | 0.283 | |
| Clef zero-shot (systemone via gateway), 600 subsample | 600 | 0.327 | 0.990 | 0.616 | 1,275 / 1,751 |
| Qwen4 main-reasoner zero-shot (chat via gateway), 600 subsample | 600 | 0.562 | 1.000 | 0.770 | 2,259 / 9,475 |

The 600-item subsample is stratified: 100 names per DGA family (suppobox, gozi, nymaim2) and 25
per benign shape.

LoRA by source (all 9,000 names): suppobox 0/2,000 caught, nymaim2 0/2,000, gozi 81/2,000. Benign
shapes with labels made of words or digits pass (EC2, ELB, S3, Akamai, googlevideo, Sentry:
100 %). Hash-labelled shapes are flagged as DGA: App Service and Front Door 0 % correct, safeframe
28 %, R2 46 %, CloudFront 82 %, API Gateway 84 %.

What it means:

- The v1 adapter learned "random letters, often `.ru`", not "machine-generated". It passed the first
  benchmark because goz looks like cryptolocker. Against word-list DGA it is worse than both
  zero-shot models, and on hash-labelled cloud names its false-positive rate (30 %) would bury a
  resolver log.
- The zero-shot models keep their false-positive budget on hex names (Clef 1 %, Qwen4 0 %) but miss
  44-67 % of word-list DGA names. No candidate is fit to serve.
- v2 needs word-list DGA families and hash-labelled benign shapes in training, and a held-out
  family of each kind for test (for example train on suppobox and gozi, hold out nymaim2; hold
  out two benign shapes). The lab gold set matters more than either public test.

## Serving on a CMP card (2026-12-07): measured, then stopped

The base and adapter ran as a second llama-server on pm204 card ...2408 (81:00.0) beside the
Qwen4 server: `hnx-llama-classifier.service` on its own port bound to the host address, -np 4, ctx 2048, the same
llama.cpp b12969 CUDA build, nft admitting only loopback and the gateway host (copies in the
lab's private host notes). It used 3.9 GB of the card's free memory. Qwen4 decode, one request
with a fixed prompt and 256 tokens, 3 runs each, no other Qwen4 traffic:

| condition | Qwen4 decode tok/s | classifier calls/s | classifier p50 / p95 ms |
|---|---:|---:|---|
| baseline, classifier not running | 102.4 | | |
| classifier loaded, idle | 102.6 | | |
| one sequential classify client | 48.8 (-52 %) | 47.6 | 18 / 31 |
| four concurrent classify clients | 50.1 (-51 %) | 65.1 | 58 / 100 |
| after stopping the classifier | 101.5 | | |

No Xid on either card. A busy classifier halves Qwen4 decode on a shared card (the GPU time-slices
between the two processes). That breaks the 10 % budget, so the unit was stopped and disabled.
Before trying again, measure at the real call rate (a resolver's new-domain rate is far below
47 per second) or rate-limit the caller, and decide whether the classifier belongs on that card
at all. A CUDA end-to-end eval was not run, because the stop rule came first. The llama.cpp path's
answers equal transformers' on CPU (see above), and the CUDA latency is in the table.

## Next

1. Lab gold set: about 300 resolver names from the lab resolver, stratified toward odd-looking
   benign names, operator-checked; then `hnx decide questions eval dga-domain` on gold.
2. dga-domain-v2: train with word-list families and hash-labelled benign shapes, and hold out one
   of each for test (see above). Re-run both public tests.
3. Serving: decide placement given the contention numbers above (a rate-limited caller on the
   shared card, or a card or host with idle compute), then repeat the contention test at the real
   call rate.
