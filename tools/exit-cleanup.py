#!/usr/bin/env python3
"""Remove lingering old configs, env backups, stray binaries and unused images from an exit host.

Runs ON the host (piped over ssh: `python3 - [--apply] < exit-cleanup.py`). Dry run by default. With --apply it first
archives every file it is about to delete into /root/gb-archive-<UTC time>.tgz (kept), then deletes them, then removes
gamebond images that are neither the running image nor the newest one other than it (kept as the rollback target).
It never touches live files: compose files, the live config, deploy.env, secrets, the running container's image.
"""
import glob, os, re, subprocess, sys, tarfile, time

APPLY = "--apply" in sys.argv
STALE = re.compile(r"(\.bak($|[-.])|\.pre[-.]|\.prev$|\.old$|\.orig$|\.new$|\.broken|\.failed|-broken-|deploy-broken|passthrough-by|before-|\.gbtmp$|\.tmp$)")

def sh(c):
    return subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()

live = sh("docker ps --format '{{.Names}}' | grep -E 'gamebond-(exit|native)'").split()
workdir = sh("docker inspect %s --format '{{index .Config.Labels \"com.docker.compose.project.working_dir\"}}'" % live[0]) if live else ""
candidates = []
for d in filter(None, [workdir, workdir and workdir + "/configs", workdir and workdir + "/secrets",
                       workdir and workdir + "/secrets/backbone", "/usr/local/bin", "/usr/local/sbin", "/etc/systemd/system"]):
    for f in sorted(glob.glob(d + "/*")):
        b = os.path.basename(f)
        if os.path.isfile(f) and STALE.search(b) and (d.startswith(workdir) and workdir or re.search(r"gb|gamebond", b)):
            candidates.append(f)
# role configs written by the retired arbiter flow are not "stale" by name; list them for a human, never delete
review = [f for f in glob.glob(workdir + "/configs/role-*.json")] if workdir else []

running_image = sh("docker inspect %s --format '{{.Config.Image}}'" % live[0]) if live else ""
images = sh("docker images --format '{{.Repository}}:{{.Tag}} {{.CreatedAt}}' | grep gamebond | sort -k2 -r").splitlines()
tags = [i.split()[0] for i in images]
keep = {running_image}
for t in tags:
    if t not in keep and len(keep) < 2:
        keep.add(t)  # newest other image stays as the rollback target
drop_images = [t for t in tags if t not in keep]

total = sum(os.path.getsize(f) for f in candidates)
print("host %s workdir %s" % (sh("hostname"), workdir))
print("stale files: %d (%.1f KB)" % (len(candidates), total / 1024))
for f in candidates[:200]:
    print("  rm", f)
print("review (not deleted):", review)
print("images kept:", sorted(keep))
print("images to remove: %d" % len(drop_images))
for t in drop_images:
    print("  rmi", t)
if not APPLY:
    print("DRY RUN: nothing changed. Re-run with --apply.")
    sys.exit(0)

if candidates:
    arc = "/root/gb-archive-%s.tgz" % time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    with tarfile.open(arc, "w:gz") as tf:
        for f in candidates:
            tf.add(f)
    print("archived to", arc)
    for f in candidates:
        os.unlink(f)
for t in drop_images:
    subprocess.run(["docker", "rmi", t], capture_output=True)
print("DONE: removed %d files, %d images" % (len(candidates), len(drop_images)))
