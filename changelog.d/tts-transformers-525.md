---
group: Security
---
The `tts` image moves `transformers` to 5.25.0, past GHSA-p9cj-vqc4-6qf6 (a flaw in `transformers serve`, which the module does not run). `coqui-tts` moves to 0.29.0 with it, because 0.28.0 cannot speak on this `transformers`; 0.29.0 also speaks English clock times and negative numbers differently. Rebuild and redeploy the image, then listen to a test render.
