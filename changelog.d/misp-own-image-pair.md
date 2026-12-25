---
group: Security
---
Module `misp`: a site can run a version that upstream has published no container images of. `image/docker-bake.hcl` builds the application and its web server (v2.5.57, tag and commit, on upstream's own recipe; the web server on nginx 1.31.11), and the role takes an own web server image as it takes an own application image: `misp_nginx_build_repositories`, `misp_nginx_image_archive` and `misp_nginx_image_archive_sha256`. The defaults stay upstream's published v2.5.54 images.
