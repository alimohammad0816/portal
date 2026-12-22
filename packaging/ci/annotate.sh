#!/bin/bash
# Run a command and repeat its output as annotations, which can be read
# without signing in, unlike job logs: the last lines of a success, more of
# a failure. GitHub shows about 4 KB of each and ten per step.
#   annotate.sh TITLE COMMAND...
title=$1
shift
log=$(mktemp)
"$@" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
kind=notice
size=3500
if [ "$code" != 0 ]; then
  kind=error
  size=30000
fi
tail -c "$size" "$log" | LC_ALL=C awk -v head="::$kind title=$title::" '
  { gsub(/\033\[[0-9;]*m/, ""); gsub(/%/, "%25") }
  length(out) + length($0) > 3800 { print head out; out = "" }
  { out = out $0 "%0A" }
  END { print head out }'
exit "$code"
