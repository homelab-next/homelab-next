---
group: Added
---
Module `ntfy`: a public name through the edge and a read-only account, so a phone's ntfy app can subscribe from anywhere. The registry row now declares an example `public_hostname` (`auth: own`, no forward auth) and the server runs with `behind-proxy` and an optional `ntfy_base_url`. A `subscriber` account reads `ntfy_subscriber_topics` and publishes nowhere; the health hook proves both. **A site selecting `ntfy` must, with this release**: add its own `public_hostname` to the registry row and copy the new description, grant `grants.public_routes.ntfy: [notify]`, add the name and host to the edge's declared lists, and create `ntfy/subscriber-password` and `ntfy/subscriber-password-hash`. Publishers, the `admin` and `publisher` accounts and their secrets are unchanged.
