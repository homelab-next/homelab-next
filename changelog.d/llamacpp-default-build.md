---
group: Changed
---
- module `llamacpp`: the default llama-server images move from llama.cpp build b12033 to b13235 (vulkan, sycl, cuda and cpu, each pinned by tag and digest; product version `0.13235.0`). A site that keeps the default gets the new build at its next converge and, if its service row states the version, updates it to `0.13235.0`; a site that sets `llamacpp_image` keeps its own.
- module `llamacpp`: the start-log check ends as soon as the server listens again: the line it waits for (`llamacpp_startup_log_until`) is now `listening on (http|unix)://`, as llama-server has written it since b12033 at the latest. With the old default the check waited until its longest timeout ran out.
