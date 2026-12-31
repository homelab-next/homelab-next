# SPDX-License-Identifier: Apache-2.0
# The upstream application image with its Debian packages and a few Python libraries upgraded
# (modules/research/README.md, "Own image with a fixed Brotli"): the upstream image is built once per
# release and keeps the packages of that day, among them ones with published holes, and a Brotli older
# than the fixes for CVE-2026-111497. The application, its version, user, entrypoint, command and
# ports are the upstream's. FROM is the reference the role's default pins (tests hold the two
# together); move them in one change.
#   docker build --no-cache --provenance=false --sbom=false -t <repository>:<tag> modules/research/image
FROM docker.io/localdeepresearch/local-deep-research:1.10.7@sha256:ce95481a35d3eebc2c1ae7bd34fad426108c3fb8d1a22f66c9e772276869c2f0
# The Python packages, each with the sha256 of its wheel for linux x86_64, CPython 3.14 (from
# https://pypi.org/pypi/<name>/<version>/json). Move the two together. An exact pin in the application's
# requirements may be passed (it records the day it was written), a declared range may not; what the
# application imports is tried after the build.
ARG BROTLI_VERSION=1.2.1
ARG BROTLI_SHA256=a998857af4fcd19920bdf5f30f0f1a23f38472a703d33e49168cd4fd32438377
ARG CERTIFI_VERSION=2026.10.18
ARG CERTIFI_SHA256=73191c47aaa79da394e8fee2dbc2ec827432cab56311122c9e47abf79e390f62
ARG NLTK_VERSION=3.10.4
ARG NLTK_SHA256=769ba5413f265b7d3e87cd163cc28efa01e29eeef8bb6080bc907949d9fcfb51
ARG PILLOW_VERSION=13.0.0
ARG PILLOW_SHA256=e91c2b1cbeae768c98752e67e717e283d68dae45717b41f2d91eaee648e37b7d
# The lowest version of Debian's brotli a build may end with, the fix the image must carry.
ARG BROTLI_DEB_VERSION=1.1.0-2+deb13u1
# Upgrades every installed Debian package from the image's own signed repositories (an edited
# configuration file stays) and, with the image's own pip, the Python packages above
# (in the application's virtual environment), then refuses the build when a
# package is held or left behind, a version was not reached, a Python distribution other than the named
# ones changed, appeared or went (a named one must have been there), or pip check reports a conflict it
# did not report before.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    app=/install/.venv/bin/python; system=/usr/local/bin/python3; \
    printf '%s --hash=sha256:%s\n' \
      "brotli==${BROTLI_VERSION}" "$BROTLI_SHA256" \
      "certifi==${CERTIFI_VERSION}" "$CERTIFI_SHA256" \
      "nltk==${NLTK_VERSION}" "$NLTK_SHA256" \
      "pillow==${PILLOW_VERSION}" "$PILLOW_SHA256" > /tmp/wheels.txt; \
    named=$(sed 's/==.*//' /tmp/wheels.txt | tr '[:upper:]' '[:lower:]'); \
    dists() { for py in "$app" "$system"; do "$py" -I -c 'import importlib.metadata as m, sys; rows = [(str(d.metadata["Name"]).lower(), str(d.version)) for d in m.distributions()]; print(*sorted(sys.prefix + " " + n + " " + ("*" if n in sys.argv[1:] else v) for n, v in rows), sep="\n")' $named; done; }; \
    conflicts() { "$system" -m pip --python "$app" check --disable-pip-version-check > "$1" || true; [ -s "$1" ] || { echo "pip check said nothing"; exit 1; }; }; \
    dists > /tmp/dists.before; \
    conflicts /tmp/check.before; \
    held=$(apt-mark showhold); \
    [ -z "$held" ] || { echo "held packages would keep their holes: $held"; exit 1; }; \
    apt-get update --error-on=any; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends -o Dpkg::Options::=--force-confold; \
    apt-get -s dist-upgrade > /tmp/pending; \
    ! grep -E '^(Inst|Remv) ' /tmp/pending || { echo "packages are left behind by the upgrade"; exit 1; }; \
    dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' \
      | awk '$1 == "brotli" && $4 == "installed" {print $2, $3}' > /tmp/floor; \
    [ -s /tmp/floor ] || { echo "no installed brotli package in the image"; exit 1; }; \
    while read -r p v; do \
      dpkg --compare-versions "$v" ge "$BROTLI_DEB_VERSION" || { echo "$p is $v, below $BROTLI_DEB_VERSION"; exit 1; }; \
    done < /tmp/floor; \
    "$system" -m pip --python "$app" install --no-cache-dir --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/wheels.txt; \
    while read -r want _; do \
      have=$("$app" -I -c 'import importlib.metadata as m, sys; print(m.version(sys.argv[1]))' "${want%%==*}"); \
      [ "$have" = "${want#*==}" ] || { echo "${want%%==*} is $have, not ${want#*==}"; exit 1; }; \
    done < /tmp/wheels.txt; \
    "$app" -I -c 'import brotli, certifi, nltk, PIL.Image'; \
    dists > /tmp/dists.after; \
    cmp /tmp/dists.before /tmp/dists.after || { echo "a Python distribution other than the named ones changed, appeared or went"; exit 1; }; \
    conflicts /tmp/check.after; \
    ! grep -vxF -f /tmp/check.before /tmp/check.after | grep -vxF 'No broken requirements found.' \
      || { echo "pip check reports a new conflict"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/wheels.txt /tmp/pending /tmp/floor /tmp/dists.before /tmp/dists.after /tmp/check.before /tmp/check.after
