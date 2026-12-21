#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-runner-job-started
#   kind: tool
#   purpose: Refuse every job on a pool runner except a push to main, or a pull request from a branch of the same repository, run from the one CI workflow file.
#   owner: platform
#   trigger: [role:ci_runner]
#   inputs: "the job's GITHUB_REPOSITORY, GITHUB_EVENT_NAME, GITHUB_REF, GITHUB_WORKFLOW_REF and the event payload at GITHUB_EVENT_PATH"
#   outputs: one line on stderr naming why a job was refused, or one line on stdout naming the accepted workflow
#   installs_to: /usr/local/libexec/hnx-ci/job-started.sh
#   exit:
#     "0": the job is a push to main or a same-repository pull request, from ci.yml; it may run
#     "1": any other job; the runner fails it before its first step
#
# The runner agent's job-started hook (ACTIONS_RUNNER_HOOK_JOB_STARTED), installed in the golden
# image as a root-owned file and named from the root-owned runner environment.  A runner label does
# not restrict which workflow takes a runner: on a pull request GitHub reads the workflow files
# from the pull request itself, so a fork can add a workflow of its own that names the pool's
# labels, or delete the same-repository condition from ci.yml.  Nothing in the workflow file can be
# the boundary; this hook is, because the job's own files cannot change it.  A hook that fails
# fails the job before its first step, so a broken hook refuses everything.
set -euo pipefail

refuse() {
  printf 'hnx-ci runner: refusing this job: %s\n' "$1" >&2
  exit 1
}

repo="${GITHUB_REPOSITORY:-}"
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || refuse "GITHUB_REPOSITORY '$repo' is not owner/repo"
event="${GITHUB_EVENT_NAME:-}"
ref="${GITHUB_REF:-}"
workflow="${GITHUB_WORKFLOW_REF:-}"

case "$event" in
  push)
    [[ "$ref" == "refs/heads/main" ]] || refuse "push to '$ref': only main runs here"
    [[ "$workflow" == "$repo/.github/workflows/ci.yml@refs/heads/main" ]] \
      || refuse "workflow '$workflow' is not $repo/.github/workflows/ci.yml on main"
    ;;
  pull_request)
    payload="${GITHUB_EVENT_PATH:-}"
    [[ -n "$payload" && -r "$payload" ]] || refuse "the event payload is not readable"
    command -v jq >/dev/null || refuse "jq is not installed, so the pull request's head cannot be read"
    head="$(jq -r '.pull_request.head.repo.full_name // empty' "$payload")" \
      || refuse "the event payload is not JSON"
    [[ -n "$head" ]] || refuse "the pull request's head repository is not in the payload (a deleted fork)"
    [[ "$head" == "$repo" ]] || refuse "pull request from '$head', not from $repo itself"
    [[ "$ref" =~ ^refs/pull/[0-9]+/merge$ ]] || refuse "ref '$ref' is not a pull request's merge ref"
    [[ "$workflow" =~ ^"$repo"/\.github/workflows/ci\.yml@refs/pull/[0-9]+/merge$ ]] \
      || refuse "workflow '$workflow' is not $repo/.github/workflows/ci.yml"
    ;;
  *)
    refuse "event '$event': only a push to main or a same-repository pull request runs here"
    ;;
esac
printf 'hnx-ci runner: accepted %s\n' "$workflow"
