---
group: Fixed
---
dfir-iris readers: the role sends `user_password` present and empty when it creates a reader. The product's user model takes the password as a required argument, so a body without it failed with HTTP 500 and created nothing; an empty password on a service account is stored as no password (key-only, as before). The test front now refuses a body without the key, as the product does.
