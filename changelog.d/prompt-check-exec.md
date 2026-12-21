---
group: Added
---
`hnx prompt-check exec -- <client> <args>`: the guard in front of a cloud command-line client. It checks the prompt on stdin, writes one text-free record line, and only then starts the client with the same bytes; a refused prompt or an argument shape other than the allowed one exits 3 and the client is never started. Module cti-pipeline installs it under the claude CLI's name first on the jobs' `PATH` (`cti_pipeline_prompt_guard`, `cti_pipeline_prompt_guard_mode`: enforce or observe), and readiness fails when the CLI is declared with the guard off (ADR-0061 slice 5).
