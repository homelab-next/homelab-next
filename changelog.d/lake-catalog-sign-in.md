---
group: Added
---
Module `lakekeeper`: an optional OpenID provider for the catalog (`lakekeeper_openid_provider_uri`,
audience and the role's own client), off by default. With it, `health` fails unless a call without a
token is refused with 401. Sign-in only: every accepted token may still do everything.
