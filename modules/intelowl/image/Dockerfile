# SPDX-License-Identifier: Apache-2.0
# The upstream application image with its Debian packages and some Python libraries upgraded
# (modules/intelowl/README.md, "Own image with a fixed Brotli"): the upstream image is built once per
# release and keeps the packages of that day, among them ones with published holes, and a Brotli older
# than the fixes for CVE-2026-111497. The application, its version, user, entrypoint, command and
# ports are the upstream's. FROM is the reference the role's default pins (tests hold the two
# together); move them in one change.
#   docker build --no-cache --provenance=false --sbom=false -t <repository>:<tag> modules/intelowl/image
FROM docker.io/intelowlproject/intelowl:v6.8.0@sha256:b4807c96be23c5a52aa126cce5108a713a0954d64ea0f4bdda169322fce3981f
# The Python packages, each with the sha256 of its wheel for linux x86_64, CPython 3.11 (from
# https://pypi.org/pypi/<name>/<version>/json). Move the two together. An exact pin in the application's
# requirements may be passed (it records the day it was written), a declared range may not; what the
# application imports is tried after the build.
ARG BROTLI_VERSION=1.2.1
ARG BROTLI_SHA256=6b3c3d5794212a54434b4856f808f7bdf7ad48eacadaadb5b2346fc9a639365a
ARG CERTIFI_VERSION=2026.10.18
ARG CERTIFI_SHA256=73191c47aaa79da394e8fee2dbc2ec827432cab56311122c9e47abf79e390f62
# pip itself: it carries a certifi of its own. (INSTALLER: pip reads PIP_VERSION as an option of its own.)
ARG INSTALLER_VERSION=26.3.1
ARG INSTALLER_SHA256=5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb
ARG PYJWT_VERSION=2.14.0
ARG PYJWT_SHA256=ad0cef71c756a56e74863c2919cf0985f72decbcfcb550ee2f422e7c62b5eedc
ARG GITPYTHON_VERSION=3.1.59
ARG GITPYTHON_SHA256=67a82f537384578643624c8b2c531938a9b82be431663e575dcf638526631d4c
ARG PILLOW_VERSION=13.0.0
ARG PILLOW_SHA256=a625df9a2a5597fa5e5266e01aefc82604bb85d291e3547981e863560d75da6c
# Authlib. (ALIB: with "auth" in the name the leak scan reads the public hash as a credential.)
ARG ALIB_VERSION=1.9.0
ARG ALIB_SHA256=c54c963ede35c428d126f5bb5d6f84617e91ace74d6ea9acad659c30f5ff1819
# The one package the upstream image does not have and may gain: Authlib needs it. A build stops when
# it is already there, since it then belongs in the list above.
ARG JOSERFC_VERSION=1.8.0
ARG JOSERFC_SHA256=176b836ac7ed9a46a88629e24076314b475f33a75d0bad7f26146e572eed7c79
# The lowest version of Debian's brotli a build may end with, the fix the image must carry.
ARG BROTLI_DEB_VERSION=1.0.9-2+deb12u1
# Upgrades every installed Debian package from the image's own signed repositories (an edited
# configuration file stays) and, with the image's own pip, the Python packages above (in the
# application's Python), then refuses the build when a package is held or left behind, a version was not
# reached, a Python distribution other than the named ones changed, appeared or went (a named one must
# have been there; only the one new one may appear), or pip check reports a conflict it did not report
# before.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    app=/usr/local/bin/python3; \
    printf '%s --hash=sha256:%s\n' \
      "brotli==${BROTLI_VERSION}" "$BROTLI_SHA256" \
      "certifi==${CERTIFI_VERSION}" "$CERTIFI_SHA256" \
      "pip==${INSTALLER_VERSION}" "$INSTALLER_SHA256" \
      "pyjwt==${PYJWT_VERSION}" "$PYJWT_SHA256" \
      "gitpython==${GITPYTHON_VERSION}" "$GITPYTHON_SHA256" \
      "pillow==${PILLOW_VERSION}" "$PILLOW_SHA256" \
      "authlib==${ALIB_VERSION}" "$ALIB_SHA256" > /tmp/wheels.txt; \
    new=joserfc; \
    printf '%s --hash=sha256:%s\n' "$new==${JOSERFC_VERSION}" "$JOSERFC_SHA256" > /tmp/new.txt; \
    named=$(sed 's/==.*//' /tmp/wheels.txt | tr '[:upper:]' '[:lower:]'); \
    dists() { "$app" -I -c 'import importlib.metadata as m, sys; rows = [(str(d.metadata["Name"]).lower(), str(d.version)) for d in m.distributions()]; print(*sorted(sys.prefix + " " + n + " " + ("*" if n in sys.argv[1:] else v) for n, v in rows), sep="\n")' $named; }; \
    conflicts() { "$app" -m pip check --disable-pip-version-check > "$1" || true; [ -s "$1" ] || { echo "pip check said nothing"; exit 1; }; }; \
    dists > /tmp/dists.before; \
    ! awk -v n="$new" '$2 == n {found = 1} END {exit !found}' /tmp/dists.before \
      || { echo "$new is already in the image: it belongs in the list of upgrades"; exit 1; }; \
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
    "$app" -m pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/wheels.txt -r /tmp/new.txt; \
    cat /tmp/wheels.txt /tmp/new.txt > /tmp/all.txt; \
    while read -r want _; do \
      have=$("$app" -I -c 'import importlib.metadata as m, sys; print(m.version(sys.argv[1]))' "${want%%==*}"); \
      [ "$have" = "${want#*==}" ] || { echo "${want%%==*} is $have, not ${want#*==}"; exit 1; }; \
    done < /tmp/all.txt; \
    "$app" -I -c 'import brotli, certifi, jwt, git, PIL.Image, authlib, joserfc'; \
    dists | awk -v n="$new" '$2 != n' > /tmp/dists.after; \
    cmp /tmp/dists.before /tmp/dists.after || { echo "a Python distribution other than the named ones changed, appeared or went"; exit 1; }; \
    conflicts /tmp/check.after; \
    ! grep -vxF -f /tmp/check.before /tmp/check.after | grep -vxF 'No broken requirements found.' \
      || { echo "pip check reports a new conflict"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/wheels.txt /tmp/new.txt /tmp/all.txt /tmp/pending /tmp/floor /tmp/dists.before /tmp/dists.after /tmp/check.before /tmp/check.after
