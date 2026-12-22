# SPDX-License-Identifier: Apache-2.0
# The upstream application image with only Brotli upgraded (modules/research/README.md, "Own image with
# a fixed Brotli"): its Python package and its libbrotli are older than the fixes for CVE-2026-111497.
# Everything else, the application, its version, user, entrypoint, command and ports, is the
# upstream's. FROM is the reference the role's default pins (tests hold the two together); move them in
# one change.
#   docker build --provenance=false --sbom=false -t <repository>:<tag> modules/research/image
FROM docker.io/localdeepresearch/local-deep-research:1.10.7@sha256:ce95481a35d3eebc2c1ae7bd34fad426108c3fb8d1a22f66c9e772276869c2f0
# The Python package and the sha256 of its wheel for linux x86_64, CPython 3.14 (from
# https://pypi.org/pypi/brotli/<version>/json). Move the two together.
ARG BROTLI_VERSION=1.2.1
ARG BROTLI_SHA256=a998857af4fcd19920bdf5f30f0f1a23f38472a703d33e49168cd4fd32438377
# An exact Debian version. The security archive keeps only its newest one, so a later rebuild
# stops here until this is moved to the version the archive then holds.
ARG BROTLI_DEB_VERSION=1.1.0-2+deb13u1
# Upgrades the installed binary packages of Debian's source package brotli from the image's own signed
# repositories and the application's Brotli (in its virtual environment, with the image's own pip),
# then refuses the build when either is not the wanted version, or when any other Debian package or
# Python distribution changed, appeared or went.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    app=/install/.venv/bin/python; system=/usr/local/bin/python3; \
    listing() { dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' | awk '$4 == "installed"'; }; \
    dists() { for py in "$app" "$system"; do "$py" -I -c 'import importlib.metadata as m, sys; print(*sorted(sys.prefix + " " + str(d.metadata["Name"]).lower() + " " + str(d.version) for d in m.distributions() if str(d.metadata["Name"]).lower() != "brotli"), sep="\n")'; done; }; \
    listing | awk '$1 != "brotli"' > /tmp/other.before; \
    dists > /tmp/dists.before; \
    wanted=""; for p in $(listing | awk '$1 == "brotli" {print $2}'); do wanted="$wanted $p=${BROTLI_DEB_VERSION}"; done; \
    [ -n "$wanted" ] || { echo "no installed brotli package in the base image"; exit 1; }; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade $wanted; \
    listing | awk '$1 == "brotli" {print $2, $3}' | while read -r p v; do \
      [ "$v" = "$BROTLI_DEB_VERSION" ] || { echo "$p is $v, not $BROTLI_DEB_VERSION"; exit 1; }; \
    done; \
    echo "brotli==${BROTLI_VERSION} --hash=sha256:${BROTLI_SHA256}" > /tmp/brotli.txt; \
    "$system" -m pip --python "$app" install --no-cache-dir --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/brotli.txt; \
    have=$("$app" -I -c 'import brotli; print(brotli.__version__)'); \
    [ "$have" = "$BROTLI_VERSION" ] || { echo "import brotli says $have, not $BROTLI_VERSION"; exit 1; }; \
    listing | awk '$1 != "brotli"' > /tmp/other.after; \
    cmp /tmp/other.before /tmp/other.after || { echo "a package other than brotli's changed"; exit 1; }; \
    dists > /tmp/dists.after; \
    cmp /tmp/dists.before /tmp/dists.after || { echo "a Python distribution other than brotli changed"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/other.before /tmp/other.after /tmp/dists.before /tmp/dists.after /tmp/brotli.txt
