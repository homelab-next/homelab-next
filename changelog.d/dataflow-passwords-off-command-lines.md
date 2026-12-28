---
group: Security
---
dataflow provider: the keystore and truststore passwords, the sensitive-properties key and the OpenID Connect client secret are no longer on a command line when the service starts. The role mounts its own copy of the image's `common.sh` (the container is recreated at the next install), and refuses an image that brings another one. The single-user password still is: the product's command takes it only as an argument.
