---
group: Added
---
The LLM gateway masks credentials in every request before any deployment sees it: values of keys named like password, token or authorization, secrets recognisable by shape (JWTs, private key blocks, cloud and forge keys, bearer tokens) and passwords in URLs become `[redacted credential]`, from one pattern list shared with `homelabnext.credential_mask`. Only the count of masked values is logged.
