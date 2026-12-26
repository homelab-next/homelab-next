---
group: Changed
---
lab-in-a-box: the controller's image has a slim runtime stage (165 MB instead of 1.69 GB): the Go toolchain and the sources stay in the build stage, and `/tmp` is a tmpfs.
