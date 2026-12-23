#!/usr/bin/env bash
# Wait until CI's run on main for a tag's commit has passed the jobs whose
# names start with PREFIX; fail as soon as one of them fails. The rest of the
# run may still be going. Jobs that appear one after another need LAST, the
# name of the one that ends them. Writes the run's id to $GITHUB_OUTPUT.
#
#   GH_TOKEN=... REPO=owner/repo packaging/ci/wait-for-ci.sh v0.2.0 PREFIX [LAST]
set -euo pipefail

tag="${1:?usage: $0 TAG PREFIX [LAST]}"
prefix="${2:?usage: $0 TAG PREFIX [LAST]}"
last="${3:-}"

sha=$(gh api "repos/$REPO/commits/$tag" --jq .sha)
echo "$tag is $sha; waiting for CI's $prefix"

# A job that never started had no runner free: retry.yml asks again, unless
# a person cancelled the run.
judge='
  [.jobs[] | select(.name | startswith($prefix))] as $jobs
  | ($run == "completed cancelled") as $stopped
  | [$jobs[] | select(.conclusion == "cancelled" and .steps == [])] as $unstarted
  | if ($unstarted != []) and ($stopped | not) then "waiting for a runner"
    elif any($jobs[]; .status == "completed" and .conclusion != "success") then "failed"
    elif $jobs == [] or any($jobs[]; .status != "completed") then
      if $stopped then "failed" else "running" end
    elif $last == "" or any($jobs[]; .name == $last) or ($run | startswith("completed")) then "passed"
    else "running" end'

while true; do
  # GitHub's API fails now and then; ask again.
  state=unknown
  if run=$(gh api "repos/$REPO/actions/workflows/ci.yml/runs?head_sha=$sha&event=push&branch=main" \
      --jq '.workflow_runs[0] // empty | "\(.id) \(.status) \(.conclusion)"') && [ -n "$run" ]; then
    id=${run%% *}
    if jobs=$(gh api "repos/$REPO/actions/runs/$id/jobs?per_page=100"); then
      state=$(jq -r --arg prefix "$prefix" --arg last "$last" --arg run "${run#* }" "$judge" <<<"$jobs")
    fi
  fi
  echo "$(date +%T) CI run ${run:-not there yet}: $prefix $state"
  case "$state" in
    passed)
      echo "run=$id" >> "${GITHUB_OUTPUT:-/dev/null}"
      exit ;;
    failed)
      echo "::error::CI's $prefix didn't pass for $tag. Re-run its failed jobs (https://github.com/$REPO/actions/runs/$id), then this one."
      exit 1 ;;
  esac
  sleep "${POLL:-30}"
done
