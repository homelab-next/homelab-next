#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Install the pre-push hook of this clone or worktree that lets a push go only after tools/ci-local
# (--fast before a push: `make precheck`, the commit leak scan, the repo-wide suites, the change's
# own tests and coverage parts; without it, everything CI selects) gave a verdict for exactly this
# tree.  The hook runs nothing itself: git opens its SSH connection BEFORE the hook,
# and a 10-minute hook let the connection idle out (`git push` exit 141); so run tools/ci-local --fast
# first, then push, and the hook only reads build/ci-local/stamp.json (12 hours, same tree hash). A worktree shares its clone's hooks directory unless
# core.hooksPath says otherwise, so the hook is written where `git rev-parse --git-path hooks`
# points. An existing hook that is not this one is kept as pre-push.saved and run first.
# `git push --no-verify` skips the hook (never do that: the operator's rule).  A job this host
# cannot run prints SKIPPED-<job> and the verdict is INCOMPLETE: the hook lets the push go and
# says so (HNX_CI_LOCAL_STRICT=1 refuses it,
# and PASS-HOST); run the missing jobs on a Linux seat (docs/ci-local.md).
#
#   tools/install-prepush-hook.sh          install (or refresh) the hook (make prepush-hook)
#
# Environment:
#   PY   the interpreter tools/ci-local uses (default: the checkout's .venv-ci, made by tools/ci-venv; a
#        hook's shell has no venv on its PATH, so the default is never the system python)
#
# hnx-script:
#   id: install-prepush-hook
#   kind: tool
#   purpose: Install the pre-push hook that passes only on a fresh tools/ci-local verdict for the tree being pushed of the clone or worktree it runs in.
#   owner: maintainers
#   trigger: [make:prepush-hook, manual]
#   inputs: PY; the clone's hooks directory (git rev-parse --git-path hooks)
#   outputs: <hooks>/pre-push (an existing foreign hook moved to pre-push.saved)
#   exit:
#     "0": installed
#     "1": not inside a git work tree
set -euo pipefail

top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "not inside a git work tree"; exit 1; }
cd "$top"
hooks=$(git rev-parse --path-format=absolute --git-path hooks)
mkdir -p "$hooks"
hook="$hooks/pre-push"
mark="# hnx: ci-local (tools/install-prepush-hook.sh)"
old_mark="# hnx: make precheck (tools/install-prepush-hook.sh)"
if [ -e "$hook" ] && ! grep -qF "$mark" "$hook" && ! grep -qF "$old_mark" "$hook"; then
  mv "$hook" "$hook.saved"
  echo "kept the existing hook as $hook.saved (it runs first)"
fi
cat > "$hook" <<HOOK
#!/usr/bin/env bash
$mark
set -euo pipefail
here=\$(dirname "\$0")
if [ -x "\$here/pre-push.saved" ]; then "\$here/pre-push.saved" "\$@"; fi
cd "\$(git rev-parse --show-toplevel)"
# git hands a hook GIT_DIR and friends: what runs below would reach this repository from anywhere
unset \$(git rev-parse --local-env-vars)
# git feeds "<local ref> <local sha> <remote ref> <remote sha>" lines: a deletion has nothing to test,
# and anything but the checked-out commit is not what ci-local would test (it runs this work tree)
zero=0000000000000000000000000000000000000000
head=\$(git rev-parse HEAD)
only_deletes=1
while read -r _ref sha _rref _rsha; do
  [ -n "\$sha" ] || continue
  if [ "\$sha" != "\$zero" ]; then
    only_deletes=0
    if [ "\$sha" != "\$head" ]; then
      echo "pre-push: pushing \$sha but HEAD is \$head: ci-local tests the checked-out commit; check it out first"
      exit 1
    fi
  fi
done
if [ "\$only_deletes" = 1 ]; then exit 0; fi
# shellcheck disable=SC2086
exec tools/ci-local --verify-stamp
HOOK
chmod +x "$hook"
echo "installed $hook: run tools/ci-local --fast, then git push (the hook checks the verdict stamp for this tree)"
