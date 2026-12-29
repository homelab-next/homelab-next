---
group: Fixed
---
A target file's `config` reaches thirteen more adapters (chat, documents, enrichment, exposure-management, feed-reader, graph-store, media, media-automation, network-sensor, research, tts, voice, web-search): the harness calls `factory(**config)`, and they took one mapping only, so any setting raised `TypeError`. A setting they do not know is refused by name.
