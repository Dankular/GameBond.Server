param(
    [string]$ImageTag,
    [string]$SshKeyPath = (Join-Path $env:USERPROFILE 'Desktop\privkey.ppk'),
    [switch]$EnableBackbone,
    [switch]$ConfigureGateway,
    [string[]]$GatewayRoutes = @(),
    [ValidateSet('IONOS', 'Apps', 'sw01')]
    [string]$PrimaryExit = 'sw01',
    # Print what would change (compose files, image, guarded config) and touch nothing on the exit.
    [switch]$DryRun,
    # Deploy only these exits (Name from the node table), in the order of the node table.
    [string[]]$OnlyNodes = @(),
    # Do not take the deploy lock on the sw01 recovery watchdog (tools/exit-recovery).
    [switch]$NoRecoveryLock
)

$ErrorActionPreference = 'Stop'
# Docker Compose and PuTTY write routine progress to stderr. PowerShell 7 can
# promote native stderr lines to terminating errors when this preference is on.
$PSNativeCommandUseErrorActionPreference = $false

$PlinkPath = 'C:\Program Files (x86)\PuTTY\plink.exe'
$PscpPath = 'C:\Program Files (x86)\PuTTY\pscp.exe'
$AppsHostKey = 'ssh-ed25519 255 SHA256:aEUdaCw8C09l+TUWYKqOgf05ty6ojqKueAZ65lK3UwI'
$RegistryConfigOnApps = '/root/.docker/config.json'
$ImageName = 'gitea.app.khosa.co/dan/gamebond-server'
$GatewayTopologyID = 'home'
$GatewaySegmentID = 'home-lan'
$GatewayAddress = '10.78.0.1'
$GatewayPrefix = '10.78.0.0/24'
$GatewayClientAddress = '10.78.0.2/24'
$GatewayMTU = 1400
$SegmentTCPPort = 49872
$GatewayBridge = [ordered]@{
    address = '10.78.0.1/24'
    dhcp_start = '10.78.0.100'
    dhcp_end = '10.78.0.249'
    dns = $GatewayDNS
    hosts = @(
        # client_dhcp: the client's gVisor stack answers DHCP for these (the AP and the PS5 behind it).
        # Only list a device here if it sits behind the client's L2 adapter: the exit stops answering it.
        [ordered]@{ mac = 'c0:15:1b:b2:80:ac'; ip = '10.78.0.10'; name = 'PS5'; client_dhcp = $true },
        [ordered]@{ mac = '1c:61:b4:39:88:e8'; ip = '10.78.0.11'; name = 'Archer'; client_dhcp = $true },
        [ordered]@{ mac = '7c:e8:b1:28:da:54'; ip = '10.78.0.13'; name = 'govee-h6076'; client_dhcp = $true },
        [ordered]@{ mac = '9e:b8:14:e2:7d:98'; ip = '10.78.0.12'; name = 'Laptop' }
    )
}
# Resolvers the client hands to its delegated hosts (at most 3 IPv4). Also used as the bridge DNS.
$GatewayDNS = @()
$Nodes = @(
    [pscustomobject]@{
        Name = 'IONOS'
        ExitID = 'ionos-exit'
        GatewayPriority = 1
        BackboneAddress = '10.79.0.1'
        Host = '194.164.124.139'
        Project = 'gamebond-exit'
        WorkDir = '/opt/gamebond/releases/exit-64b7d7a'
        Service = 'server'
        Container = 'gamebond-exit-server-1'
        ConfigPath = '/opt/gamebond/releases/exit-64b7d7a/configs/server.json'
        BackboneConfig = 'backbone/ionos.json'
        BackbonePeerIPs = @('138.199.201.16', '195.154.119.136')
        HostKey = 'ssh-ed25519 255 SHA256:GHgyVmHR0Z2nG2SOW9gdB5VFG5q/c+GvKAseDnEqAR4'
    },
    [pscustomobject]@{
        Name = 'Apps'
        ExitID = 'apps-exit'
        GatewayPriority = 2
        BackboneAddress = '10.79.0.2'
        Host = '138.199.201.16'
        Project = 'gamebond-native'
        WorkDir = '/opt/gamebond/releases/native-live'
        Service = 'server'
        Container = 'gamebond-native-server-1'
        ConfigPath = '/opt/gamebond/releases/native-live/configs/local-server.json'
        BackboneConfig = 'backbone/apps.json'
        BackbonePeerIPs = @('194.164.124.139', '195.154.119.136')
        HostKey = $AppsHostKey
    },
    [pscustomobject]@{
        Name = 'sw01'
        ExitID = 'sw01-exit'
        GatewayPriority = 3
        BackboneAddress = '10.79.0.6'
        Host = '195.154.119.136'
        Project = 'gamebond-native'
        WorkDir = '/opt/gamebond/releases/native-live'
        Service = 'server'
        Container = 'gamebond-native-server-1'
        ConfigPath = '/opt/gamebond/releases/native-live/configs/local-server.json'
        BackboneConfig = 'backbone/sw01.json'
        BackbonePeerIPs = @('194.164.124.139', '138.199.201.16')
        HostKey = 'ssh-ed25519 255 SHA256:XCISmhReqHz3imFknVlKQMFW1trp8sfES9c4PhSNlAg'
    }
)

if ($ConfigureGateway) {
    # Cross-exit L2 attachment uses the private WireGuard/BGP mesh.
    $EnableBackbone = $true
    if ($GatewayRoutes.Count -gt 32) { throw 'GatewayRoutes supports at most 32 IPv4 prefixes.' }
    foreach ($route in $GatewayRoutes) {
        $parsedRoute = $null
        if (-not [System.Net.IPNetwork]::TryParse($route, [ref]$parsedRoute) -or
            $parsedRoute.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedRoute.PrefixLength -eq 0 -or $parsedRoute.ToString() -ne $route) {
            throw "Gateway route must be a canonical non-default IPv4 CIDR: $route"
        }
    }
}

if (-not (Test-Path -LiteralPath $PlinkPath) -or -not (Test-Path -LiteralPath $PscpPath)) {
    throw 'PuTTY plink.exe and pscp.exe are required.'
}
if (-not (Test-Path -LiteralPath $SshKeyPath)) {
    throw "SSH key not found: $SshKeyPath"
}

if ([string]::IsNullOrWhiteSpace($ImageTag)) {
    $ImageTag = (& git -C (Join-Path $PSScriptRoot '..') rev-parse --verify HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the current GameBond.Server commit.' }
}
if ($ImageTag -notmatch '^[0-9a-f]{40}$') {
    throw 'ImageTag must be a 40-character Gitea commit SHA.'
}
$Image = "$ImageName`:$ImageTag"

if ($EnableBackbone) {
    $localOverlay = Join-Path $PSScriptRoot '..\compose.backbone.legacy.yaml'
    $localFirewallTemplate = Join-Path $PSScriptRoot 'backbone\firewall-apply.sh'
    $localFirewallUnit = Join-Path $PSScriptRoot 'backbone\firewall.service'
    if (-not (Test-Path -LiteralPath $localOverlay) -or -not (Test-Path -LiteralPath $localFirewallTemplate) -or -not (Test-Path -LiteralPath $localFirewallUnit)) {
        throw 'Backbone overlay or firewall files are missing.'
    }
    foreach ($node in $Nodes) {
        $localConfig = Join-Path $PSScriptRoot $node.BackboneConfig
        if (-not (Test-Path -LiteralPath $localConfig)) {
            throw "Backbone configuration file is missing for $($node.Name): $localConfig"
        }
        $null = Get-Content -Raw -LiteralPath $localConfig | ConvertFrom-Json
    }
}

$TempRoot = Join-Path ([IO.Path]::GetTempPath()) "gamebond-deploy-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $TempRoot | Out-Null
$AuthLocal = Join-Path $TempRoot 'registry-config.json'
$DeployResults = @()

function Invoke-Plink {
    param($Node, [string]$RemoteCommand)

    $plinkArgs = @('-batch', '-i', $SshKeyPath)
    if ($Node.HostKey) { $plinkArgs += @('-hostkey', $Node.HostKey) }
    $plinkArgs += "root@$($Node.Host)"
    $plinkArgs += $RemoteCommand
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $PlinkPath @plinkArgs 2>&1
        $nativeExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($nativeExitCode -ne 0) {
        throw "$($Node.Name) SSH command failed: $($output -join ' ')"
    }
    return ($output -join "`n").Trim()
}

function Copy-ToNode {
    param($Node, [string]$LocalPath, [string]$RemotePath)

    $pscpArgs = @('-batch', '-i', $SshKeyPath)
    if ($Node.HostKey) { $pscpArgs += @('-hostkey', $Node.HostKey) }
    $pscpArgs += $LocalPath
    $pscpArgs += "root@$($Node.Host):$RemotePath"
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $PscpPath @pscpArgs 2>&1
        $nativeExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($nativeExitCode -ne 0) {
        throw "$($Node.Name) file staging failed: $($output -join ' ')"
    }
}

function Copy-FromNode {
    param($Node, [string]$RemotePath, [string]$LocalPath)

    $pscpArgs = @('-batch', '-i', $SshKeyPath)
    if ($Node.HostKey) { $pscpArgs += @('-hostkey', $Node.HostKey) }
    $pscpArgs += "root@$($Node.Host):$RemotePath"
    $pscpArgs += $LocalPath
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $PscpPath @pscpArgs 2>&1
        $nativeExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($nativeExitCode -ne 0) {
        throw "$($Node.Name) file retrieval failed: $($output -join ' ')"
    }
}

$RemoteDeployCode = @'
import json, os, pathlib, shutil, stat, subprocess, sys, tempfile, time

name, project, work, service, container, auth_file, image, config_path, backbone_file, overlay_file, firewall_file, unit_file, gateway_file = sys.argv[1:]
compose_file = os.path.join(work, "compose.yaml")
env_file = os.path.join(work, "deploy.env")
compose = ["docker", "compose", "--project-name", project, "--env-file", env_file, "-f", compose_file]
overlay_target = os.path.join(work, "compose.backbone.legacy.yaml")
backbone_enabled = bool(config_path)
gateway_enabled = bool(gateway_file)
gateway_plan = json.loads(pathlib.Path(gateway_file).read_text(encoding="utf-8")) if gateway_enabled else None
if backbone_enabled:
    compose += ["-f", overlay_target]

# Deploy and rollback must use the compose files the live container was created with. The hand-run ionos exit
# uses compose.backbone.legacy.yaml; leaving it out crash-loops the exit (2026-12-05). Without -EnableBackbone the
# live set is reused as is.
def live_compose_files():
    try:
        out = subprocess.check_output(["docker", "inspect", container, "--format",
                                       '{{index .Config.Labels "com.docker.compose.project.config_files"}}'],
                                      text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return []
    return [p for p in out.split(",") if p and os.path.exists(p)]

live_files = live_compose_files()
if live_files and not backbone_enabled:
    compose = ["docker", "compose", "--project-name", project, "--env-file", env_file]
    for live_file in live_files:
        compose += ["-f", live_file]

# Configs that must keep their L2 bridge block through a deploy; copies are kept for rollback.
config_backups = {}
for guarded_path in (os.path.join(work, "configs", "server.json"), os.path.join(work, "configs", "local-server.json")):
    if os.path.exists(guarded_path):
        guarded_data = pathlib.Path(guarded_path).read_bytes()
        config_backups[guarded_path] = (guarded_data, os.stat(guarded_path), b'"bridge"' in guarded_data)

def restore_dropped_bridges():
    restored = False
    for path, (data, old_stat, had_bridge) in config_backups.items():
        if had_bridge and b'"bridge"' not in pathlib.Path(path).read_bytes():
            write_atomic(path, data, old_stat)
            print("RESTORED_CONFIG: " + path + " (deploy dropped the bridge block)")
            restored = True
    return restored

# Watchdogs that rewrite the exit's config when the exit looks unhealthy. A deploy restarts the exit, so they must be
# paused for its duration: on 2026-12-05 the control-plane watchdog on ionos saw the restart, "promoted", and wrote
# the passthrough config (no bridge, needs a token file that is not there) over server.json, so the exit crashed.
WATCHDOG_UNITS = ("gamebond-controlplane", "gb-role-arbiter")
paused_units = []

def resume_watchdogs():
    for unit in paused_units:
        subprocess.run(["systemctl", "start", unit], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("WATCHDOG_RESUMED: " + unit)

if os.environ.get("GB_DRY_RUN"):
    image_present = subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL).returncode == 0
    print("DRY_RUN compose command: " + " ".join(compose[2:]))
    print("DRY_RUN live compose files: " + (", ".join(live_files) or "(container not found)"))
    print("DRY_RUN image present on host: " + str(image_present))
    for unit in WATCHDOG_UNITS:
        if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0:
            print("DRY_RUN would pause watchdog: " + unit)
    for path, (data, old_stat, had_bridge) in config_backups.items():
        print("DRY_RUN guarded config " + path + ": bridge block " + ("present" if had_bridge else "absent"))
    try:
        print("DRY_RUN current env image: " + [l for l in pathlib.Path(env_file).read_text().splitlines()
                                                if l.startswith("GAMEBOND_IMAGE=")][0])
    except Exception:
        pass
    for leftover in (auth_file, backbone_file, overlay_file, firewall_file, unit_file, gateway_file):
        if leftover:
            try:
                os.unlink(leftover)
            except OSError:
                pass
    print(json.dumps({"host": name, "image": image, "image_id": "dry-run", "health": "dry-run"}))
    sys.exit(0)

import atexit
atexit.register(resume_watchdogs)
for unit in WATCHDOG_UNITS:
    if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0:
        subprocess.run(["systemctl", "stop", unit], check=True)
        paused_units.append(unit)
        print("WATCHDOG_PAUSED: " + unit)

auth_dir = tempfile.mkdtemp(prefix="gb-registry-")
old_env = None
changed_env = False
old_config = None
old_overlay = None
overlay_existed = False
changed_backbone = False
old_backbone_active = False
firewall_active = False
old_firewall_script = None
old_firewall_unit = None
firewall_script_existed = False
firewall_unit_existed = False
changed_firewall = False
changed_gateway = False
old_gateway_files = {}

def run(args, **kwargs):
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.STDOUT)
    completed = subprocess.run(args, check=True, text=True, **kwargs)
    if completed.stdout:
        print(completed.stdout, end="")
    return completed

def write_atomic(path, data, old_stat=None, default_mode=0o644):
    fd, temp_path = tempfile.mkstemp(prefix=".gb-deploy-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp_path, stat.S_IMODE(old_stat.st_mode) if old_stat else default_mode)
        os.chown(temp_path, old_stat.st_uid if old_stat else 0, old_stat.st_gid if old_stat else 0)
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise

def set_image_value(contents, image):
    lines = contents.decode("utf-8").splitlines()
    matches = [i for i, line in enumerate(lines) if line.startswith("GAMEBOND_IMAGE=")]
    if len(matches) != 1:
        raise RuntimeError("deploy.env must contain exactly one GAMEBOND_IMAGE entry")
    lines[matches[0]] = "GAMEBOND_IMAGE=" + image
    return ("\n".join(lines) + "\n").encode("utf-8")

def set_backbone_value(contents, backbone):
    config = json.loads(contents)
    config["exit_backbone"] = backbone
    return (json.dumps(config, indent=2) + "\n").encode("utf-8")

def set_gateway_value(contents, plan):
    config = json.loads(contents)
    l2 = config.get("l2")
    if not isinstance(l2, dict) or l2.get("enabled") is not True:
        raise RuntimeError("gateway provisioning requires enabled l2 config")
    for field in ("bridge", "segment_socket_path", "segment_listen_address", "segment_remote_address",
                  "segment_token_file", "segment_members_file"):
        l2.pop(field, None)
    l2["segment_id"] = plan["segment_id"]
    l2["segment_token_file"] = "/run/secrets/gamebond-backbone/segment-attachment.token"
    if plan["primary"]:
        l2["bridge"] = plan["bridge"]
        l2["segment_listen_address"] = plan["listen_address"]
        l2["segment_members_file"] = "/run/secrets/gamebond-backbone/segment-members.json"
        l2.pop("segment_token_file", None)
    else:
        l2["segment_remote_address"] = plan["primary_address"]
    config["provisioning"] = plan["provisioning"]
    return (json.dumps(config, indent=2) + "\n").encode("utf-8")

def gateway_secret_dir():
    value = "./secrets/backbone"
    for line in pathlib.Path(env_file).read_text(encoding="utf-8").splitlines():
        if line.startswith("GAMEBOND_BACKBONE_KEYS_DIR="):
            value = line.split("=", 1)[1].strip().strip('"').strip("'")
            break
    path = pathlib.Path(value)
    if not path.is_absolute():
        path = pathlib.Path(work) / path
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path

def write_gateway_secrets(plan):
    root = gateway_secret_dir()
    members_path = root / "segment-members.json"
    token_path = root / "segment-attachment.token"
    paths = (members_path, token_path)
    for path in paths:
        old_gateway_files[str(path)] = path.read_bytes() if path.exists() else None
    if plan["primary"]:
        members_data = (json.dumps(plan["members"], indent=2) + "\n").encode("utf-8")
        write_atomic(str(members_path), members_data, default_mode=0o600)
        token_path.unlink(missing_ok=True)
    elif members_path.exists():
        members_path.unlink()
    if not plan["primary"]:
        token_data = (plan["token_hex"] + "\n").encode("ascii")
        write_atomic(str(token_path), token_data, default_mode=0o600)

def restore_gateway_secrets():
    for path, contents in old_gateway_files.items():
        if contents is None:
            pathlib.Path(path).unlink(missing_ok=True)
        else:
            write_atomic(path, contents, default_mode=0o600)

try:
    details = json.loads(subprocess.check_output(["docker", "inspect", container], text=True))[0]
    labels = details["Config"].get("Labels") or {}
    if labels.get("com.docker.compose.project") != project or labels.get("com.docker.compose.service") != service:
        raise RuntimeError("live container Compose labels do not match the configured target")
    if labels.get("com.docker.compose.project.working_dir") != work:
        raise RuntimeError("live container Compose work directory does not match the configured target")

    current_health = (details["State"].get("Health") or {}).get("Status", details["State"].get("Status", "unknown"))
    current_env = pathlib.Path(env_file).read_text(encoding="utf-8")
    already_configured = not backbone_enabled and not gateway_enabled
    if backbone_enabled:
        current_config_bytes = pathlib.Path(config_path).read_bytes()
        current_config = json.loads(current_config_bytes)
        requested_backbone = json.loads(pathlib.Path(backbone_file).read_text(encoding="utf-8"))
        requested_config = set_backbone_value(current_config_bytes, requested_backbone)
        if gateway_enabled:
            requested_config = set_gateway_value(requested_config, gateway_plan)
        config_matches = current_config_bytes == requested_config
        ports = details.get("NetworkSettings", {}).get("Ports") or {}
        expected_ports = all(ports.get(port) for port in ("51820/udp", "51821/udp"))
        firewall_active = subprocess.run(["systemctl", "is-active", "--quiet", "gamebond-backbone-firewall.service"]).returncode == 0
        overlay_matches = os.path.isfile(overlay_target) and pathlib.Path(overlay_target).read_bytes() == pathlib.Path(overlay_file).read_bytes()
        firewall_matches = os.path.isfile("/usr/local/sbin/gamebond-backbone-firewall") and pathlib.Path("/usr/local/sbin/gamebond-backbone-firewall").read_bytes() == pathlib.Path(firewall_file).read_bytes()
        old_backbone_active = current_config.get("exit_backbone") is not None or expected_ports or firewall_active
        gateway_matches = True
        if gateway_enabled:
            secret_root = gateway_secret_dir()
            token_path = secret_root / "segment-attachment.token"
            members_path = secret_root / "segment-members.json"
            if gateway_plan["primary"]:
                expected_members = (json.dumps(gateway_plan["members"], indent=2) + "\n").encode("utf-8")
                members_match = members_path.is_file() and members_path.read_bytes() == expected_members
                token_matches = not token_path.exists()
            else:
                members_match = not members_path.exists()
                token_matches = token_path.is_file() and token_path.read_bytes() == (gateway_plan["token_hex"] + "\n").encode("ascii")
            gateway_matches = token_matches and members_match
        already_configured = config_matches and overlay_matches and firewall_matches and expected_ports and firewall_active and gateway_matches
    if details["Config"].get("Image") == image and current_health == "healthy" and "GAMEBOND_IMAGE=" + image in current_env.splitlines() and already_configured:
        print(json.dumps({"host": name, "image": image, "image_id": details["Image"], "health": current_health, "skipped": True}))
        sys.exit(0)

    os.chmod(auth_file, 0o600)
    shutil.copyfile(auth_file, os.path.join(auth_dir, "config.json"))
    os.chmod(os.path.join(auth_dir, "config.json"), 0o600)
    pull_env = os.environ.copy()
    pull_env["DOCKER_CONFIG"] = auth_dir
    if subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode != 0:
        run(["docker", "pull", image], env=pull_env)

    old_env = pathlib.Path(env_file).read_bytes()
    env_stat = os.stat(env_file)

    if backbone_enabled:
        old_config = pathlib.Path(config_path).read_bytes()
        config_stat = os.stat(config_path)
        requested_backbone = json.loads(pathlib.Path(backbone_file).read_text(encoding="utf-8"))
        new_config = set_backbone_value(old_config, requested_backbone)
        if gateway_enabled:
            new_config = set_gateway_value(new_config, gateway_plan)
            changed_gateway = True
            write_gateway_secrets(gateway_plan)
        write_atomic(config_path, new_config, config_stat)
        changed_backbone = True
        overlay_existed = os.path.exists(overlay_target)
        overlay_stat = os.stat(overlay_target) if overlay_existed else None
        if overlay_existed:
            old_overlay = pathlib.Path(overlay_target).read_bytes()
        write_atomic(overlay_target, pathlib.Path(overlay_file).read_bytes(), overlay_stat, 0o644)

        firewall_target = "/usr/local/sbin/gamebond-backbone-firewall"
        unit_target = "/etc/systemd/system/gamebond-backbone-firewall.service"
        os.makedirs(os.path.dirname(firewall_target), exist_ok=True)
        os.makedirs(os.path.dirname(unit_target), exist_ok=True)
        firewall_script_existed = os.path.exists(firewall_target)
        firewall_unit_existed = os.path.exists(unit_target)
        if firewall_script_existed:
            old_firewall_script = pathlib.Path(firewall_target).read_bytes()
        if firewall_unit_existed:
            old_firewall_unit = pathlib.Path(unit_target).read_bytes()
        shutil.copyfile(firewall_file, firewall_target)
        os.chmod(firewall_target, 0o755)
        shutil.copyfile(unit_file, unit_target)
        os.chmod(unit_target, 0o644)
        changed_firewall = True
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", "gamebond-backbone-firewall.service"])
        run(["systemctl", "restart", "gamebond-backbone-firewall.service"])

    run(compose + ["config", "--quiet"])
    new_env = set_image_value(old_env, image)
    write_atomic(env_file, new_env, env_stat)
    changed_env = True

    run(compose + ["up", "-d", "--no-deps", "--force-recreate", service], cwd=work)
    container_id = subprocess.check_output(compose + ["ps", "-q", service], cwd=work, text=True).strip()
    if not container_id:
        raise RuntimeError("Compose returned no container ID")

    health = "starting"
    for _ in range(45):
        current = json.loads(subprocess.check_output(["docker", "inspect", container_id], text=True))[0]
        state = current["State"]
        health = (state.get("Health") or {}).get("Status", state.get("Status", "unknown"))
        if health == "healthy":
            break
        if state.get("Status") in ("exited", "dead"):
            raise RuntimeError("container entered " + state["Status"])
        time.sleep(2)
    if health != "healthy":
        raise RuntimeError("container health timed out: " + health)

    current = json.loads(subprocess.check_output(["docker", "inspect", container_id], text=True))[0]
    if current["Config"]["Image"] != image:
        raise RuntimeError("running container image does not match requested image")
    for path, (data, old_stat, had_bridge) in config_backups.items():
        if had_bridge and b'"bridge"' not in pathlib.Path(path).read_bytes():
            raise RuntimeError("deploy dropped the bridge block from " + path)
    print(json.dumps({"host": name, "image": image, "image_id": current["Image"], "health": health}))
except Exception as error:
    print("DEPLOY_ERROR: " + repr(error))
    failed_id = locals().get("container_id")
    if failed_id:
        try:
            failed_logs = subprocess.run(["docker", "logs", "--tail", "40", failed_id], stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, check=False).stdout
            for line in failed_logs.splitlines()[-12:]:
                print("CONTAINER_LOG: " + line[:1200])
        except Exception as log_error:
            print("CONTAINER_LOG_ERROR: " + repr(log_error))
    bridge_restored = False
    try:
        bridge_restored = restore_dropped_bridges()
    except Exception as restore_error:
        print("ROLLBACK_CONFIG_ERROR: " + repr(restore_error))
    if bridge_restored or (changed_env and old_env is not None) or (changed_backbone and old_config is not None) or changed_firewall or changed_gateway:
        try:
            if changed_env and old_env is not None:
                write_atomic(env_file, old_env, os.stat(env_file))
            rollback_compose = compose
            if changed_backbone and old_config is not None:
                write_atomic(config_path, old_config, os.stat(config_path))
                if overlay_existed and old_backbone_active:
                    write_atomic(overlay_target, old_overlay, os.stat(overlay_target))
                else:
                    try:
                        os.unlink(overlay_target)
                    except FileNotFoundError:
                        pass
                    rollback_compose = compose[:-2]
            if changed_gateway:
                restore_gateway_secrets()
            if changed_firewall:
                if not firewall_active:
                    subprocess.run(["systemctl", "disable", "--now", "gamebond-backbone-firewall.service"], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    subprocess.run(["/usr/local/sbin/gamebond-backbone-firewall", "--remove"], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if firewall_script_existed:
                    write_atomic("/usr/local/sbin/gamebond-backbone-firewall", old_firewall_script, default_mode=0o755)
                else:
                    pathlib.Path("/usr/local/sbin/gamebond-backbone-firewall").unlink(missing_ok=True)
                if firewall_unit_existed:
                    write_atomic("/etc/systemd/system/gamebond-backbone-firewall.service", old_firewall_unit, default_mode=0o644)
                else:
                    pathlib.Path("/etc/systemd/system/gamebond-backbone-firewall.service").unlink(missing_ok=True)
                subprocess.run(["systemctl", "daemon-reload"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if firewall_active:
                    subprocess.run(["systemctl", "restart", "gamebond-backbone-firewall.service"], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(rollback_compose + ["up", "-d", "--no-deps", "--force-recreate", service], cwd=work,
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            rollback_health = "unknown"
            for _ in range(30):
                time.sleep(2)
                rolled = subprocess.run(["docker", "inspect", container, "--format",
                                         "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}"],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout.strip()
                rollback_health = rolled or "missing"
                if rollback_health == "healthy":
                    break
            print("ROLLBACK_HEALTH: " + rollback_health)
        except Exception as rollback_error:
            print("ROLLBACK_ERROR: " + repr(rollback_error))
    raise
finally:
    for path in (auth_file, backbone_file, overlay_file, firewall_file, unit_file, gateway_file):
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    shutil.rmtree(auth_dir, ignore_errors=True)
'@

# The recovery watchdog on sw01 (tools/exit-recovery) restores unhealthy exits to their known-good state. A deploy
# takes its lock so the two do not fight; the lock expires on its own if this script dies, and the watchdog then
# recovers every exit.
$RecoveryNode = @($Nodes | Where-Object Name -eq 'sw01')[0]
$RecoveryLockTaken = $false
if (-not $DryRun -and -not $NoRecoveryLock) {
    try {
        $lockOutput = Invoke-Plink $RecoveryNode 'if [ -d /var/lib/gb-recovery ]; then date +%s > /var/lib/gb-recovery/lock-all && echo locked; fi'
        if ($lockOutput -match 'locked') { $RecoveryLockTaken = $true; Write-Host 'Recovery watchdog: deploy lock taken on sw01' }
        else { Write-Warning 'Recovery watchdog not installed on sw01; deploying without it.' }
    }
    catch { Write-Warning "Could not reach the recovery watchdog on sw01: $($_.Exception.Message)" }
}

try {
    $GatewayPlanFiles = @{}
    $DeployNodes = @($Nodes)
    if ($ConfigureGateway) {
        $primaryNode = @($Nodes | Where-Object Name -eq $PrimaryExit)
        if ($primaryNode.Count -ne 1) { throw "Unknown primary gateway exit: $PrimaryExit" }
        $primaryNode = $primaryNode[0]

        # The segment broker authorizes each passthrough exit by the stable
        # identity derived from that exit's configured GameBond session.
        $sessionIDs = @{}
        foreach ($node in $Nodes) {
            $localServerConfig = Join-Path $TempRoot "$($node.Name)-server.json"
            Copy-FromNode $node $node.ConfigPath $localServerConfig
            $serverConfig = Get-Content -Raw -LiteralPath $localServerConfig | ConvertFrom-Json
            $sessionID = [string]$serverConfig.session
            if ($sessionID -notmatch '^[0-9a-fA-F]{32}$') {
                throw "$($node.Name) server config must contain a 16-byte hexadecimal session before gateway provisioning"
            }
            $sessionIDs[$node.Name] = $sessionID.ToLowerInvariant()
        }

        $memberTokens = @{}
        foreach ($node in $Nodes) {
            $token = [byte[]]::new(32)
            [Security.Cryptography.RandomNumberGenerator]::Fill($token)
            $memberTokens[$node.Name] = [Convert]::ToHexString($token).ToLowerInvariant()
            [Array]::Clear($token, 0, $token.Length)
        }

        $members = [System.Collections.Generic.List[object]]::new()
        foreach ($node in $Nodes) {
            $null = $members.Add([ordered]@{
                identity = "exit-$($node.ExitID)-session-$($sessionIDs[$node.Name])"
                token_hex = $memberTokens[$node.Name]
                mobility_group = 'home-exit-mesh'
                vlan = [ordered]@{}
            })
        }

        $revision = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $listenAddress = "$($primaryNode.BackboneAddress):$SegmentTCPPort"
        foreach ($node in $Nodes) {
            $isPrimary = $node.Name -eq $PrimaryExit
            $mode = if ($isPrimary) { 'primary' } else { 'passthrough' }
            $provisioning = [ordered]@{
                revision = $revision
                topology_id = $GatewayTopologyID
                segment_id = $GatewaySegmentID
                exit_id = $node.ExitID
                mode = $mode
                link = [ordered]@{
                    client_address = $GatewayClientAddress
                    exit_address = $GatewayAddress
                    mtu = $GatewayMTU
                }
                gateway_address = $GatewayAddress
                dhcp_authority_id = $primaryNode.ExitID
            }
            if ($GatewayRoutes.Count -gt 0) { $provisioning.routes = @($GatewayRoutes) }
            # Every exit advertises the same delegation, so the client serves the same hosts on any exit.
            $delegated = @($GatewayBridge.hosts | Where-Object { $_.client_dhcp } | ForEach-Object { [ordered]@{ mac = $_.mac; ip = $_.ip; name = $_.name } })
            if ($delegated.Count -gt 0) {
                $provisioning.client_hosts = $delegated
                if ($GatewayDNS.Count -gt 0) { $provisioning.client_dns = @($GatewayDNS) }
            }
            $plan = [ordered]@{
                primary = $isPrimary
                segment_id = $GatewaySegmentID
                bridge = $GatewayBridge
                listen_address = $listenAddress
                primary_address = $listenAddress
                token_hex = if ($isPrimary) { '' } else { $memberTokens[$node.Name] }
                members = if ($isPrimary) { @($members.ToArray()) } else { @() }
                provisioning = $provisioning
            }
            $gatewayPlanPath = Join-Path $TempRoot "gateway-$($node.Name).json"
            $planJson = ConvertTo-Json -InputObject $plan -Depth 30
            [IO.File]::WriteAllText($gatewayPlanPath, $planJson + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
            $GatewayPlanFiles[$node.Name] = $gatewayPlanPath
        }

        # Bring the shared Layer 2 authority up before exits begin attaching to it.
        $DeployNodes = @($primaryNode) + @($Nodes | Where-Object Name -ne $PrimaryExit)
    }
    if ($OnlyNodes.Count -gt 0) {
        $DeployNodes = @($DeployNodes | Where-Object { $OnlyNodes -contains $_.Name })
        if ($DeployNodes.Count -ne $OnlyNodes.Count) { throw "Unknown node in -OnlyNodes: $($OnlyNodes -join ',')" }
    }

    # Apps is already authorized for the private Gitea registry. Stage its Docker
    # auth file only for the duration of this rollout; the script never prints it.
    Copy-FromNode $Nodes[1] $RegistryConfigOnApps $AuthLocal

    foreach ($node in $DeployNodes) {
        Write-Host "Deploying $Image to $($node.Name)"
        $nonce = [guid]::NewGuid().ToString('N')
        $remoteAuth = "/tmp/gb-registry-$nonce.json"
        Copy-ToNode $node $AuthLocal $remoteAuth

        $dryEnv = if ($DryRun) { 'GB_DRY_RUN=1' } else { '' }
        $remoteConfig = ''
        $remoteOverlay = ''
        $remoteConfigPath = ''
        $remoteFirewall = ''
        $remoteFirewallUnit = ''
        $remoteGateway = ''
        if ($EnableBackbone) {
            $localConfig = Join-Path $PSScriptRoot $node.BackboneConfig
            $remoteConfig = "/tmp/gb-backbone-$nonce.json"
            $remoteOverlay = "/tmp/gb-backbone-overlay-$nonce.yaml"
            $remoteFirewall = "/tmp/gb-backbone-firewall-$nonce.sh"
            $remoteFirewallUnit = "/tmp/gb-backbone-firewall-$nonce.service"
            $remoteConfigPath = $node.ConfigPath
            $localFirewall = Join-Path $TempRoot "firewall-$($node.Name).sh"
            $localFirewallUnitPrepared = Join-Path $TempRoot "firewall-$($node.Name).service"
            $firewallText = (Get-Content -Raw -LiteralPath $localFirewallTemplate).Replace('__PEER_IPS__', ($node.BackbonePeerIPs -join ' ')).Replace('__LOCAL_PUBLIC_IP__', $node.Host).Replace("`r`n", "`n").Replace("`r", "`n")
            $unitText = (Get-Content -Raw -LiteralPath $localFirewallUnit).Replace("`r`n", "`n").Replace("`r", "`n")
            [System.IO.File]::WriteAllText($localFirewall, $firewallText, [System.Text.UTF8Encoding]::new($false))
            [System.IO.File]::WriteAllText($localFirewallUnitPrepared, $unitText, [System.Text.UTF8Encoding]::new($false))
            Copy-ToNode $node $localConfig $remoteConfig
            Copy-ToNode $node $localOverlay $remoteOverlay
            Copy-ToNode $node $localFirewall $remoteFirewall
            Copy-ToNode $node $localFirewallUnitPrepared $remoteFirewallUnit
        }
        if ($ConfigureGateway) {
            $remoteGateway = "/tmp/gb-gateway-$nonce.json"
            Copy-ToNode $node $GatewayPlanFiles[$node.Name] $remoteGateway
        }

        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RemoteDeployCode))
        $remoteCommand = "printf '%s' '$payload' | base64 -d | $dryEnv python3 - '$($node.Name)' '$($node.Project)' '$($node.WorkDir)' '$($node.Service)' '$($node.Container)' '$remoteAuth' '$Image' '$remoteConfigPath' '$remoteConfig' '$remoteOverlay' '$remoteFirewall' '$remoteFirewallUnit' '$remoteGateway'"
        $output = Invoke-Plink $node $remoteCommand
        $summaryLine = @($output -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') } | Select-Object -Last 1)
        if (-not $summaryLine) { throw "$($node.Name) deploy did not return a summary: $output" }
        $summary = $summaryLine[0] | ConvertFrom-Json
        if ($DryRun -or $output -match 'RESTORED_CONFIG|ROLLBACK_|WATCHDOG_') {
            ($output -split "`r?`n") | Where-Object { $_ -match '^(DRY_RUN|RESTORED_CONFIG|ROLLBACK_|DEPLOY_ERROR|CONTAINER_LOG|WATCHDOG_)' } | ForEach-Object { Write-Host "  $_" }
        }
        $DeployResults += $summary
        Write-Host "$($summary.host): $($summary.image) ($($summary.health))"
    }

    $imageIds = @($DeployResults | Select-Object -ExpandProperty image_id | Sort-Object -Unique)
    if ($DeployResults.Count -ne $DeployNodes.Count -or $imageIds.Count -ne 1) {
        throw 'Rollout incomplete or deployed image IDs differ.'
    }

    $DeployResults | ConvertTo-Json -Depth 4
}
finally {
    if ($RecoveryLockTaken) {
        try { [void](Invoke-Plink $RecoveryNode 'rm -f /var/lib/gb-recovery/lock-all'); Write-Host 'Recovery watchdog: deploy lock released' }
        catch { Write-Warning "Could not release the sw01 deploy lock (it expires on its own): $($_.Exception.Message)" }
    }
    if (Test-Path -LiteralPath $AuthLocal) { Remove-Item -LiteralPath $AuthLocal -Force }
    if (Test-Path -LiteralPath $TempRoot) {
        Get-ChildItem -LiteralPath $TempRoot -File -Force | Remove-Item -Force
        if (-not (Get-ChildItem -LiteralPath $TempRoot -Force | Select-Object -First 1)) {
            Remove-Item -LiteralPath $TempRoot -Force
        }
    }
}
