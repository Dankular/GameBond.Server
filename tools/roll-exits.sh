#!/usr/bin/env bash
# Rolling exit deploy that does not depend on this PC's own tunnel. The apply runs ON the control plane (sw01), which is
# off the bond, one node at a time in the order given (put the exit carrying traffic last), and stops at the first
# failure. SSH from sw01 to the exits uses a forwarded agent; no key is written to sw01, and each node's WireGuard key is
# read from the node itself (-keys-live).
#   tools/roll-exits.sh <40-hex image tag> <node,node,...> [dry]
# Run from Git Bash in GameBond.Server. Needs ~/.ssh/privkey_from_ppk. Nodes later in the list are untouched if an
# earlier one fails, and each failed node restores its own previous files and image.
set -euo pipefail
tag="${1:?image tag}"; nodes="${2:?node list in apply order}"; mode="${3:-}"
cp="root@195.154.119.136"
key="${GB_SSH_KEY:-$HOME/.ssh/privkey_from_ppk}"
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"; ssh-agent -k >/dev/null 2>&1 || true' EXIT
(cd "$root" && GOOS=linux GOARCH=amd64 go build -o "$tmp/gbctl" ./cmd/gbctl)
cp "$root/fleet/fleet.json" "$root/compose.backbone.legacy.yaml" "$tmp/"
eval "$(ssh-agent -s)" >/dev/null
ssh-add "$key" 2>&1 | tail -1
sshopts=(-A -i "$key" -o BatchMode=yes -o ConnectTimeout=8)
dir="/tmp/gbroll-$$"
ssh "${sshopts[@]}" "$cp" "mkdir -p $dir"
scp -q -i "$key" -o BatchMode=yes "$tmp/gbctl" "$tmp/fleet.json" "$tmp/compose.backbone.legacy.yaml" "$cp:$dir/"
extra=""; [ "$mode" = "dry" ] && extra="-dry-run"
# The job runs detached so a dropped session cannot kill it half way; its log is read back with short calls.
ssh "${sshopts[@]}" "$cp" "cd $dir && chmod +x gbctl && (nohup ./gbctl fleet apply -f fleet.json -keys-live -sequential ${GB_DRAIN:+-drain-wait $GB_DRAIN} -only '$nodes' \
  -image 'gitea.app.khosa.co/dan/gamebond-server:$tag' -overlay compose.backbone.legacy.yaml \
  -ssh-args '-o BatchMode=yes -o StrictHostKeyChecking=accept-new' $extra > roll.log 2>&1; echo EXIT=\$? >> roll.log) </dev/null >/dev/null 2>&1 &"
echo "started on sw01: $dir/roll.log"
for i in $(seq 1 60); do
  sleep 3
  out="$(ssh "${sshopts[@]}" "$cp" "tail -n 4 $dir/roll.log" 2>&1 || true)"
  if echo "$out" | grep -q '^EXIT='; then ssh "${sshopts[@]}" "$cp" "cat $dir/roll.log; rm -rf $dir"; exit 0; fi
done
echo "still running; read $dir/roll.log on sw01"
