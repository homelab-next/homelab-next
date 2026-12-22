---
group: Added
---
ci-runner: a new golden image is booted once in a canary VM (the job-started hook, the agent, the container engine) before any slot can take it; an image that fails is not installed and the install fails.
