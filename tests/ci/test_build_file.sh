#!/usr/bin/env bash
# CRYPTFS-3: Jenkins reports "No stack recognised" because the repo root has
# no cloudstack.build.yaml. Assert the file exists and declares the four
# phases Jenkins/cws run.
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
f="$root/cloudstack.build.yaml"
rc=0
if [ ! -f "$f" ]; then
  echo "FAIL: $f missing (Jenkins: 'No stack recognised')"; exit 1
fi
for key in stack setup build test verify; do
  grep -Eq "^[[:space:]]*$key:" "$f" || { echo "FAIL: '$key' not declared in cloudstack.build.yaml"; rc=1; }
done
[ $rc -eq 0 ] && echo "OK"
exit $rc
