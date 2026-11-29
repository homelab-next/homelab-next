---
group: Fixed
---
LLM gateway: the URL-part guard fails closed (a field that does not decode, such as `1e999`, no longer hides an `image_url` part from a local backend) and scans fields as a stream instead of building a tree; request bodies in flight are budgeted (`-max-body-bytes-inflight`, set with the reply budget and `GOMEMLIMIT` from `gateway_mem_limit` by the module, which refuses budgets that do not fit); and `n_predict` is no longer forwarded, so an engine cannot generate past the output the call reserved.
