#!/usr/bin/env bash
# gb-role-arbiter: automatic primary takeover for the standby exit (apps).
#
# ionos is the preferred primary. This runs on the STANDBY host only.
#   * standby is passthrough and the preferred primary has been unreachable for DOWN_SECS
#       -> promote: install the primary config, SIGHUP the exit, roll back if it is not healthy in time.
#   * standby is primary and the preferred primary is reachable again
#       -> demote: install the passthrough config, SIGHUP the exit (the preferred primary wins, so there is
#          never a second DHCP authority once it is back).
# "Preferred primary reachable" means its segment broker answers over the backbone from inside this exit's
# container namespace. The broker only listens while that exit is a healthy primary, so a live host with a dead
# exit container (the failure that took the LAN down) still counts as down. PEER_PUBLIC is informational only.
#
# Environment (from /etc/gamebond-role.env):
#   WORK            release directory with configs/ and deploy.env
#   CONFIG          live config file the container mounts (e.g. $WORK/configs/local-server.json)
#   PRIMARY_CFG     config to run as primary   (mode=primary, bridge, segment_listen_address)
#   PASSTHROUGH_CFG config to run as passthrough (mode=passthrough, segment_remote_address)
#   CONTAINER       container name
#   PEER_BROKER     host:port of the preferred primary's segment broker on the backbone
#   PEER_PUBLIC     host:port reachable on the preferred primary's public address (e.g. :22)
#   DOWN_SECS       consecutive seconds of unreachability before promoting (default 12)
#   UP_SECS         consecutive seconds of reachability before demoting (default 10)
#   HEALTHY_SECS    seconds to wait for the container to turn healthy after a role change (default 60)
#   DRY_RUN=1       log what would happen, change nothing
set -u

: "${DOWN_SECS:=12}" "${UP_SECS:=10}" "${HEALTHY_SECS:=60}" "${DRY_RUN:=0}"
for v in WORK CONFIG PRIMARY_CFG PASSTHROUGH_CFG CONTAINER PEER_BROKER; do
  [ -n "${!v:-}" ] || { echo "gb-role-arbiter: $v is not set" >&2; exit 2; }
done

log() { echo "gb-role-arbiter: $*"; }

tcp_ok() { # host:port
  local host=${1%:*} port=${1##*:}
  timeout 2 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}

mode_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["provisioning"]["mode"])' "$1" 2>/dev/null; }

# The backbone mesh lives inside the exit container's network namespace, so probe the broker from there.
broker_ok() {
  local pid host=${PEER_BROKER%:*} port=${PEER_BROKER##*:}
  pid=$(docker inspect -f '{{.State.Pid}}' "$CONTAINER" 2>/dev/null)
  [ -n "$pid" ] && [ "$pid" != 0 ] || return 1
  nsenter -t "$pid" -n timeout 2 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}

peer_alive() { broker_ok; }

healthy() { [ "$(docker inspect "$CONTAINER" --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' 2>/dev/null)" = healthy ]; }

switch_to() { # primary|passthrough
  local want=$1 src backup
  if [ "$want" = primary ]; then src=$PRIMARY_CFG; else src=$PASSTHROUGH_CFG; fi
  [ "$(mode_of "$src")" = "$want" ] || { log "REFUSING: $src is not a $want config"; return 1; }
  if [ "$DRY_RUN" = 1 ]; then log "DRY RUN: would switch to $want using $src"; return 0; fi
  backup="$CONFIG.arbiter-prev-$(date +%s)"
  cp -p "$CONFIG" "$backup" && cp "$src" "$CONFIG" || { log "could not install $src"; return 1; }
  log "switching to $want (previous config saved at $backup); SIGHUP $CONTAINER"
  docker kill -s HUP "$CONTAINER" >/dev/null 2>&1 || { log "SIGHUP failed"; cp -p "$backup" "$CONFIG"; return 1; }
  local waited=0
  sleep 3
  while [ $waited -lt "$HEALTHY_SECS" ]; do
    if healthy && [ "$(docker inspect "$CONTAINER" --format '{{.State.Status}}')" = running ]; then
      log "now $want and healthy"
      return 0
    fi
    sleep 3; waited=$((waited + 3))
  done
  log "NOT healthy ${HEALTHY_SECS}s after switching to $want; rolling back to the previous config"
  cp -p "$backup" "$CONFIG"
  docker kill -s HUP "$CONTAINER" >/dev/null 2>&1 || docker restart "$CONTAINER" >/dev/null 2>&1
  return 1
}

down=0 up=0
log "started: $CONTAINER mode=$(mode_of "$CONFIG") peer broker=$PEER_BROKER public=$PEER_PUBLIC dry_run=$DRY_RUN"
while true; do
  mode=$(mode_of "$CONFIG")
  if peer_alive; then up=$((up + 1)); down=0; else down=$((down + 1)); up=0; fi
  case "$mode" in
    passthrough)
      if [ "$down" -ge "$DOWN_SECS" ]; then
        log "preferred primary unreachable for ${down}s; promoting"
        switch_to primary && down=0 || down=0
      fi ;;
    primary)
      if [ "$up" -ge "$UP_SECS" ] && broker_ok; then
        log "preferred primary is serving again (broker reachable for ${up}s); demoting"
        switch_to passthrough
        up=0
      fi ;;
    *) log "unknown mode '$mode'; doing nothing" ;;
  esac
  sleep 1
done
