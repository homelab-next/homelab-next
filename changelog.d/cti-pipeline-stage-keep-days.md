---
group: Added
---

- **CTI pipeline: staged items can expire.** `cti_pipeline_stage_keep_days` ({kind: days}) makes the handoff step remove a lane's staged items older than their name's UTC stamp, before it prunes handed-off ones. See [the README](modules/cti-pipeline/README.md), "Handoff".