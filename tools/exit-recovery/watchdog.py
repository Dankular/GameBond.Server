#!/usr/bin/env python3
"""gb-exit-recovery: an independent watchdog that runs on sw01 (not an exit) and recovers every exit.

It never changes roles. It keeps, per exit, a last-known-good copy of deploy.env (image) and the server config, and
when an exit stays unhealthy it puts those back and recreates the container. That is also the safety net for a
deployment: deploy-exits.ps1 takes a deploy lock here, and if a deploy dies without releasing it, recovery resumes
when the lock's TTL runs out and puts every exit back to its known-good state.

State machine per exit (see decide()):
  healthy              -> remember how long it has been healthy; after good_after seconds snapshot it as known-good
  unhealthy, locked    -> do nothing (a deploy owns the exit)
  unhealthy < failures -> wait
  unhealthy >= failures-> recover, at most max_recoveries per window seconds

Usage: watchdog.py --config /etc/gb-recovery/exits.json [--once] [--dry-run]
"""
import argparse
import json
import logging
import os
import pathlib
import subprocess
import sys
import time

log = logging.getLogger("gb-exit-recovery")

DEFAULTS = {"interval": 5, "failures": 6, "good_after": 300, "max_recoveries": 3, "window": 600,
            "lock_ttl": 900, "state_dir": "/var/lib/gb-recovery", "health_timeout": 12, "recover_wait": 90,
            "pause_units": ["gamebond-controlplane", "gb-role-arbiter"]}


class Exit:
    def __init__(self, raw):
        self.name = raw["name"]
        self.ssh = raw["ssh"]
        self.ssh_args = raw.get("ssh_args", [])
        self.container = raw["container"]
        self.workdir = raw["workdir"]
        self.project = raw["project"]
        self.service = raw.get("service", "server")
        self.compose_files = raw.get("compose_files", ["compose.yaml"])
        self.config = raw["config"]  # path relative to workdir
        # Roles change at runtime (the control plane promotes and demotes exits), so a config is only worth keeping as
        # known-good when it is the exit's normal role: provisioning.mode == default_mode and the guard path is set
        # (l2.bridge for a primary, l2.segment_remote_address for a passthrough standby).
        self.default_mode = raw.get("default_mode", "")
        self.guard = raw.get("guard", "")
        self.failed = 0
        self.healthy_since = None
        self.recoveries = []


def decide(failed, locked, recoveries, now, failures, max_recoveries, window):
    """Return 'ok', 'wait', 'locked', 'recover' or 'limited' for an unhealthy exit."""
    if locked:
        return "locked"
    if failed < failures:
        return "wait"
    recent = [t for t in recoveries if now - t < window]
    if len(recent) >= max_recoveries:
        return "limited"
    return "recover"


def config_ok(data, guard, default_mode=""):
    """A config is worth keeping as known-good if it parses, is in the exit's default role and has its guarded key."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError):
        return False
    if default_mode and (doc.get("provisioning") or {}).get("mode") != default_mode:
        return False
    if not guard:
        return True
    node = doc
    for part in guard.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return bool(node)


def lock_active(state_dir, name, now, ttl):
    """A deploy lock is a file holding the unix time it was taken; 'all' covers every exit."""
    for who in (name, "all"):
        path = pathlib.Path(state_dir) / ("lock-" + who)
        try:
            taken = float(path.read_text().strip())
        except (OSError, ValueError):
            continue
        if now - taken < ttl:
            return True
    return False


def run_ssh(ex, command, timeout, stdin=None):
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *ex.ssh_args, ex.ssh, command]
    return subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)


def healthy(ex, cfg):
    cmd = ("docker inspect %s --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}'"
           % ex.container)
    try:
        out = run_ssh(ex, cmd, cfg["health_timeout"])
    except subprocess.TimeoutExpired:
        return False
    return out.returncode == 0 and out.stdout.decode().strip() in ("healthy", "running")


def fetch(ex, relpath, cfg):
    out = run_ssh(ex, "cat %s/%s" % (ex.workdir, relpath), cfg["health_timeout"])
    return out.stdout if out.returncode == 0 else None


def snapshot_dir(cfg, ex):
    return pathlib.Path(cfg["state_dir"]) / ex.name / "good"


def take_snapshot(ex, cfg):
    env = fetch(ex, "deploy.env", cfg)
    conf = fetch(ex, ex.config, cfg)
    if not env or not conf or not config_ok(conf, ex.guard, ex.default_mode):
        log.warning("%s: not snapshotting (env or config missing, or guarded key absent)", ex.name)
        return False
    d = snapshot_dir(cfg, ex)
    d.mkdir(parents=True, exist_ok=True)
    changed = not (d / "deploy.env").exists() or (d / "deploy.env").read_bytes() != env or \
        not (d / "config.json").exists() or (d / "config.json").read_bytes() != conf
    if changed:
        (d / "deploy.env").write_bytes(env)
        (d / "config.json").write_bytes(conf)
        (d / "taken").write_text(str(int(time.time())))
        log.info("%s: known-good snapshot updated", ex.name)
    return True


def remote_put(ex, relpath, data, cfg):
    target = "%s/%s" % (ex.workdir, relpath)
    cmd = "cat > %s.gbtmp && chmod --reference=%s %s.gbtmp && mv %s.gbtmp %s" % (target, target, target, target, target)
    out = run_ssh(ex, cmd, cfg["health_timeout"] * 2, stdin=data)
    if out.returncode != 0:
        raise RuntimeError("write %s failed: %s" % (relpath, out.stderr.decode()[:200]))


def recover(ex, cfg, dry_run):
    d = snapshot_dir(cfg, ex)
    if not (d / "deploy.env").exists() or not (d / "config.json").exists():
        log.error("%s: no known-good snapshot yet, cannot recover", ex.name)
        return False
    files = " ".join("-f %s/%s" % (ex.workdir, f) for f in ex.compose_files)
    compose = "docker compose --project-name %s --env-file %s/deploy.env %s up -d --no-deps --force-recreate %s" % (
        ex.project, ex.workdir, files, ex.service)
    if dry_run:
        log.info("%s: DRY RUN would pause %s, restore known-good env (then config if needed), run: %s", ex.name,
                 ",".join(cfg["pause_units"]), compose)
        return True
    paused = []
    try:
        for unit in cfg["pause_units"]:
            if run_ssh(ex, "systemctl is-active --quiet %s" % unit, 15).returncode == 0:
                run_ssh(ex, "systemctl stop %s" % unit, 30)
                paused.append(unit)
        # Step 1: put back the image/env only. The live config may be in a role the control plane chose on purpose.
        # Step 2, only if that did not help: put back the default-role config too.
        for step_name, put_config in (("image+env", False), ("image+env+config", True)):
            remote_put(ex, "deploy.env", (d / "deploy.env").read_bytes(), cfg)
            if put_config:
                remote_put(ex, ex.config, (d / "config.json").read_bytes(), cfg)
            run_ssh(ex, "cd %s && %s" % (ex.workdir, compose), 120)
            deadline = time.time() + cfg["recover_wait"]
            while time.time() < deadline:
                if healthy(ex, cfg):
                    log.info("%s: recovered after restoring %s", ex.name, step_name)
                    return True
                time.sleep(3)
            log.warning("%s: still unhealthy after restoring %s", ex.name, step_name)
        log.error("%s: still unhealthy after recovery", ex.name)
        return False
    finally:
        for unit in paused:
            run_ssh(ex, "systemctl start %s" % unit, 30)


def step(ex, cfg, now, dry_run):
    if healthy(ex, cfg):
        ex.failed = 0
        ex.healthy_since = ex.healthy_since or now
        if now - ex.healthy_since >= cfg["good_after"]:
            if take_snapshot(ex, cfg):
                ex.healthy_since = now
        return "ok"
    ex.failed += 1
    ex.healthy_since = None
    locked = lock_active(cfg["state_dir"], ex.name, now, cfg["lock_ttl"])
    verdict = decide(ex.failed, locked, ex.recoveries, now, cfg["failures"], cfg["max_recoveries"], cfg["window"])
    if verdict == "recover":
        log.warning("%s: unhealthy for %d checks, recovering", ex.name, ex.failed)
        ex.recoveries.append(now)
        if recover(ex, cfg, dry_run):
            ex.failed = 0
    elif verdict in ("locked", "limited"):
        log.info("%s: unhealthy (%d), %s", ex.name, ex.failed, verdict)
    return verdict


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    raw = json.load(open(args.config))
    cfg = {**DEFAULTS, **{k: v for k, v in raw.items() if k != "exits"}}
    exits = [Exit(e) for e in raw["exits"]]
    pathlib.Path(cfg["state_dir"]).mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    while True:
        now = time.time()
        for ex in exits:
            try:
                step(ex, cfg, now, args.dry_run)
            except Exception as err:  # one exit's failure must not stop the others
                log.error("%s: %r", ex.name, err)
        if args.once:
            return 0
        time.sleep(cfg["interval"])


if __name__ == "__main__":
    sys.exit(main())
