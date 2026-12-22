#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-runner-job-started
#   kind: tool
#   purpose: Refuse every job on a pool runner except a push to main or a same-repository pull request from ci.yml, and the jobs of a private repository that the image's private-jobs list names.
#   owner: platform
#   trigger: [role:ci_runner]
#   inputs: "the job's GITHUB_REPOSITORY, GITHUB_EVENT_NAME, GITHUB_REF, GITHUB_WORKFLOW_REF, the event payload at GITHUB_EVENT_PATH and the file private-jobs beside the hook"
#   outputs: one line on stderr naming why a job was refused, or one line on stdout naming the accepted workflow
#   installs_to: /usr/local/libexec/hnx-ci/job-started.sh
#   exit:
#     "0": the job is a push to main or a same-repository pull request from ci.yml, or one the private-jobs list names; it may run
#     "1": any other job; the runner fails it before its first step
#
# The runner agent's job-started hook (ACTIONS_RUNNER_HOOK_JOB_STARTED), installed in the golden
# image as a root-owned file and named from the root-owned runner environment.  A runner label does
# not restrict which workflow takes a runner: on a pull request GitHub reads the workflow files
# from the pull request itself, so a fork can add a workflow of its own that names the pool's
# labels, or delete the same-repository condition from ci.yml.  Nothing in the workflow file can be
# the boundary; this hook is, because the job's own files cannot change it.  A hook that fails
# fails the job before its first step, so a broken hook refuses everything.
#
# private-jobs, a root-owned file in the hook's own directory (never a path from the environment,
# which a workflow can set), widens this for PRIVATE repositories only, one line each:
# `OWNER/NAME WORKFLOW EVENT,EVENT`.  A listed workflow file runs for its listed events: push,
# schedule and workflow_dispatch on main; a same-repository pull request; merge_group on main's
# merge queue.  No list, or an unreadable one, adds nothing.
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

# the pull request's head is this repository, and the workflow file is the pull request's own $1
same_repository_pull_request() {
  local file="$1" payload head
  payload="${GITHUB_EVENT_PATH:-}"
  [[ -n "$payload" && -r "$payload" ]] || refuse "the event payload is not readable"
  command -v jq >/dev/null || refuse "jq is not installed, so the pull request's head cannot be read"
  head="$(jq -r '.pull_request.head.repo.full_name // empty' "$payload")" \
    || refuse "the event payload is not JSON"
  [[ -n "$head" ]] || refuse "the pull request's head repository is not in the payload (a deleted fork)"
  [[ "$head" == "$repo" ]] || refuse "pull request from '$head', not from $repo itself"
  [[ "$ref" =~ ^refs/pull/[0-9]+/merge$ ]] || refuse "ref '$ref' is not a pull request's merge ref"
  [[ "$workflow" =~ ^"$repo"/\.github/workflows/"$file"@refs/pull/[0-9]+/merge$ ]] \
    || refuse "workflow '$workflow' is not $repo/.github/workflows/$file"
}

accept() {
  printf 'hnx-ci runner: accepted %s\n' "$workflow"
  exit 0
}

# the private repositories' list; every comparison is of exact strings (the quoted side of == is
# never a pattern).  What no line accepts goes on to the rules below.
# The directory comes from $0, not BASH_SOURCE: bash takes an inherited BASH_SOURCE variable.
self="$0"
list=""
[[ "$self" == /* ]] && list="${self%/*}/private-jobs"
if [[ -f "$list" && -r "$list" ]]; then
  while IFS=' ' read -r name file events; do
    [[ "$name" == "$repo" && ",$events," == *",$event,"* ]] || continue
    at="$repo/.github/workflows/$file@"
    [[ "$workflow" == "$at"* ]] || continue
    case "$event" in
      push | schedule | workflow_dispatch)
        if [[ "$ref" == "refs/heads/main" && "$workflow" == "${at}refs/heads/main" ]]; then accept; fi
        ;;
      pull_request)
        same_repository_pull_request "$file"
        accept
        ;;
      merge_group)
        if [[ "$ref" =~ ^refs/heads/gh-readonly-queue/main/pr-[0-9]+-[0-9a-f]{40}$ && "$workflow" == "$at$ref" ]]; then
          accept
        fi
        ;;
    esac
  done < "$list"
fi

case "$event" in
  push)
    [[ "$ref" == "refs/heads/main" ]] || refuse "push to '$ref': only main runs here"
    [[ "$workflow" == "$repo/.github/workflows/ci.yml@refs/heads/main" ]] \
      || refuse "workflow '$workflow' is not $repo/.github/workflows/ci.yml on main"
    ;;
  pull_request)
    same_repository_pull_request ci.yml
    ;;
  *)
    refuse "event '$event': only a push to main or a same-repository pull request runs here (and a private repository's jobs on the private-jobs list)"
    ;;
esac
accept
