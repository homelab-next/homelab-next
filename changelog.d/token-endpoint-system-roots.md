---
group: Fixed
---

- A lake client that signs in with its own account no longer refuses a sign-in service with a public certificate when a private CA is set: that CA is trusted for the token request beside the system's roots, and still alone for the catalog ([lake-writer](modules/lake-writer/README.md)).
