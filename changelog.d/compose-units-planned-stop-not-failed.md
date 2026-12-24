---
group: Fixed
---
llamacpp and strata: stopping the unit no longer leaves it "failed". `docker compose up --abort-on-container-exit` ends with 130 on a planned stop; the units now count that code as success and still restart a container that ends by itself with it. Every other code stays a failure. Applying this changes the unit file, so the role restarts the model server.
