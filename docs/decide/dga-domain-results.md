---
summary: dga-domain v1 on the public-benchmark tier - Clef and main-reasoner zero-shot vs a Qwen3-1.7B LoRA, on a held-out DGA family.
summary_of: outline:sha256:ac55333e6de7dce0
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

## Next

1. Lab gold set: about 300 resolver names from the lab resolver, stratified toward odd-looking
   benign names, operator-checked; then `hnx decide questions eval dga-domain` on gold.
2. Serving: llama-server with the GGUF adapter on spare CMP memory (pm204 81:00.0), separate port
   and unit, with the contention measurement ADR-0055 decision 10 asks for (Qwen4 decode tok/s
   with and without classifier load). Not done in this window: the workstation llama.cpp build ran
   on CPU (no CUDA backend loaded), and the pm204 Qwen4 services are not to be disturbed without a
   planned slot.
3. A harder public test: a word-list DGA family and a hex-heavy benign set.
