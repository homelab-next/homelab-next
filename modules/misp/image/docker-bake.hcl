# SPDX-License-Identifier: Apache-2.0
# The two own images of an application version that upstream has published no container image of:
# upstream's own recipe, at the commit that built the images the role's defaults pin, given the newer
# version; on it the package upgrade and the patched start scripts of Dockerfile; and a web server
# with that version's static files (Dockerfile.web).
#   cd modules/misp/image && docker buildx bake --no-cache --provenance=false --sbom=false
# Move MISP_TAG and MISP_COMMIT together: `git ls-remote https://github.com/MISP/MISP.git '<tag>^{}'`.

variable "MISP_TAG" {
  default = "v2.5.57"
}
variable "MISP_COMMIT" {
  default = "d60f2fe56923dcf83af09c8c2cd63d557d7be0e3"
}
# what follows the version in the two images' tags: the PHP and the nginx they bring, and -r<N>,
# counting up with every change to this directory
variable "CORE_SUFFIX" {
  default = "php8.4.29-r1"
}
variable "WEB_SUFFIX" {
  default = "nginx1.31.11-r1"
}

group "default" {
  targets = ["core", "web"]
}

# The recipe takes the version by tag, so that the image's own version file reads like upstream's;
# Dockerfile then holds the checkout to MISP_COMMIT. Its base images are pinned here by digest: the
# recipe names them by tag.
target "upstream" {
  context = "https://github.com/MISP/misp-docker.git#eb289ffa3b14d3a4d523ce5c79205b504cea7703:core"
  contexts = {
    "python:3.14-slim-trixie"   = "docker-image://docker.io/library/python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0"
    "composer:2.11.3"           = "docker-image://docker.io/library/composer:2.11.3@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f"
    "ghcr.io/php/pie:1.6.1-bin" = "docker-image://ghcr.io/php/pie:1.6.1-bin@sha256:2ca18ec63249ff2d8b9936afeea88ab2e9225041980c16b7ad99ce0fccb014a6"
  }
  args = {
    CORE_TAG                = MISP_TAG
    PHP_API_VERSION         = "20240924"
    PHP_PACKAGE_VERSION     = "8.4"
    PYPI_SETUPTOOLS_VERSION = ">=84.1.0"
    PYPI_SUPERVISOR_VERSION = ">=4.3.0"
    # the recipe pins it for v2.5.54; v2.5.56 and later need this one
    PYPI_MISP_STIX_VERSION = "==2026.12.10"
  }
}

target "core" {
  context    = "."
  dockerfile = "Dockerfile"
  contexts   = { upstream = "target:upstream" }
  args       = { BASE = "upstream", MISP_COMMIT = MISP_COMMIT }
  tags       = ["localhost/hnx-misp-core:${MISP_TAG}-${CORE_SUFFIX}"]
}

target "web" {
  context    = "."
  dockerfile = "Dockerfile.web"
  contexts   = { core = "target:core" }
  tags       = ["localhost/hnx-misp-nginx:${MISP_TAG}-${WEB_SUFFIX}"]
}
