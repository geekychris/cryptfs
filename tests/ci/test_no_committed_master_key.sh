#!/usr/bin/env bash
# CRYPTFS-4: the demo master key must not be committed. Assert that
# demo_encrypted/.master_key is untracked and gitignored.
set -u
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root" || exit 1
f="demo_encrypted/.master_key"
rc=0
if [ -n "$(git ls-files -- "$f")" ]; then
  echo "FAIL: $f is tracked in git"; rc=1
fi
if ! git check-ignore -q -- "$f"; then
  echo "FAIL: $f is not gitignored"; rc=1
fi
[ $rc -eq 0 ] && echo "OK"
exit $rc
