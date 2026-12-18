# One command from a committed Core change to running exits (and optionally the client):
#
#   Core commit -> Core tag core-<12hex> pushed -> Server go.mod pin bumped + committed + pushed (CI builds the image)
#   -> wait for the image -> deploy-exits.ps1 (dry run, then apply) -> post-deploy numbers
#   -> optionally: Speedify pin bumped, client built (gating tests), committed, installed, verified, rolled back on failure.
#
# Nothing changes unless you say so. With no switches it only checks and prints the plan:
#   .\tools\release.ps1                                   plan + local checks, changes nothing
#   .\tools\release.ps1 -Push                             pin bump, commit, push Core tag + Server (CI builds the image)
#   .\tools\release.ps1 -Push -Deploy                     ... then wait for the image and deploy it to -Nodes (default netcup)
#   .\tools\release.ps1 -Push -Deploy -BuildClient        ... then bump + build + commit the client (no restart)
#   .\tools\release.ps1 -Push -Deploy -BuildClient -InstallClient   ... then install it (restarts the client)
#   .\tools\release.ps1 -Deploy -ImageTag <40-hex>        deploy an image that already exists (e.g. a rollback)
#
# Deploying an exit restarts its server container: clients on it move to another exit for a few seconds. The client
# only moves on a real failure and stays where it lands (it does not walk back), so say so before running -Deploy.
[CmdletBinding()]
param(
    [string[]]$Nodes = @('netcup'),
    [string]$KeysDir = $env:GAMEBOND_FLEET_KEYS,
    [string]$SshKeyPath = (Join-Path $env:USERPROFILE '.ssh\privkey_from_ppk'),
    [string]$Remote = 'gitea',
    [string]$ImageTag = '',
    [switch]$Push,
    [switch]$Deploy,
    [switch]$BuildClient,
    [switch]$InstallClient,
    [switch]$IncludeGateway,
    [switch]$SkipTests,
    [int]$WaitMinutes = 25
)
$ErrorActionPreference = 'Stop'
$server = Split-Path -Parent $PSScriptRoot
$workspace = Split-Path -Parent $server
$core = Join-Path $workspace 'GameBond.Core'
$speedify = Join-Path $workspace 'Speedify'
$coreModule = 'github.com/Dankular/GameBond.Core'
$registry = 'gitea.app.khosa.co/dan/gamebond-server'

function Say($m) { Write-Host "[release] $m" }
function Fail($m) { Write-Host "[release] STOP: $m" -ForegroundColor Red; exit 1 }
# Runs a native command in a directory; stops on a non-zero exit. Returns its output lines.
function Invoke-Tool([string]$dir, [string]$exe, [string[]]$a) {
    Push-Location $dir
    try {
        $ErrorActionPreference = 'Continue' # git/go print progress on stderr; the exit code is what counts
        $out = & $exe @a 2>&1
        if ($LASTEXITCODE -ne 0) { throw "$exe $($a -join ' ') failed ($LASTEXITCODE):`n$($out -join "`n")" }
        return $out
    } finally { Pop-Location }
}
function Invoke-Git([string]$dir, [string[]]$a) { Invoke-Tool $dir 'git' $a }
function Invoke-Ssh([string]$dest, [string]$cmd) {
    $ErrorActionPreference = 'Continue'
    $out = & ssh -i ($SshKeyPath -replace '\\', '/') -o BatchMode=yes -o ConnectTimeout=10 $dest $cmd 2>&1
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
}
function Clean([string]$dir, [string]$name) {
    $dirty = Invoke-Git $dir @('status', '--porcelain', '--untracked-files=no')
    if ($dirty) { Fail "$name has uncommitted changes; commit or stash them first:`n$($dirty -join "`n")" }
}

# ---- fleet + node selection -------------------------------------------------------------------------------------
$fleet = Get-Content (Join-Path $server 'fleet\fleet.json') -Raw | ConvertFrom-Json
$targets = @()
foreach ($n in $Nodes) {
    $node = $fleet.nodes | Where-Object { $_.name -eq $n }
    if (-not $node) { Fail "no node '$n' in fleet.json (nodes: $(($fleet.nodes.name) -join ', '))" }
    if ($node.role -eq 'gateway' -and -not $IncludeGateway) {
        Fail "'$n' is the gateway (L2/DHCP authority). Restarting it takes the LAN down; pass -IncludeGateway only if you mean it."
    }
    $targets += $node
}

# ---- 1. what is being released ----------------------------------------------------------------------------------
Clean $core 'GameBond.Core'
Clean $server 'GameBond.Server'
if ($BuildClient -or $InstallClient) { Clean $speedify 'Speedify' }
$coreBranch = (Invoke-Git $core @('rev-parse', '--abbrev-ref', 'HEAD') | Select-Object -First 1).Trim()
if ($coreBranch -ne 'main') { Fail "Core is on '$coreBranch', not main" }
$coreSha = (Invoke-Git $core @('rev-parse', 'HEAD') | Select-Object -First 1).Trim()
$core12 = $coreSha.Substring(0, 12)
$env:TZ = 'UTC'
$coreStamp = (Invoke-Git $core @('log', '-1', '--format=%cd', '--date=format-local:%Y%m%d%H%M%S', 'HEAD') | Select-Object -First 1).Trim()
$modText = Get-Content (Join-Path $server 'go.mod') -Raw
if ($modText -notmatch [regex]::Escape($coreModule) + ' (v\d+\.\d+\.\d+-0\.)\d{14}-([0-9a-f]{12})') { Fail 'cannot read the current Core pin from go.mod' }
$prefix = $Matches[1]; $oldHash = $Matches[2]
$pin = "$prefix$coreStamp-$core12"
$tag = "core-$core12"
Say "Core HEAD  : $core12 ($((Invoke-Git $core @('log','-1','--format=%s','HEAD') | Select-Object -First 1).Trim()))"
Say "Pin        : $pin  (was ...-$oldHash)"
Say "Core tag   : $tag"
Say "Exits      : $(($targets.name) -join ', ')  (restart their server container)"
if (-not $KeysDir -and $Deploy) { Fail 'deploying needs -KeysDir (or GAMEBOND_FLEET_KEYS): the folder with <node>.wg.key' }

# ---- 2. local checks (no network, no changes) -------------------------------------------------------------------
if (-not $SkipTests) {
    Say 'Core: go vet + go test ./... (about 4 minutes)'
    Invoke-Tool $core 'go' @('vet', './...') | Out-Null
    Invoke-Tool $core 'go' @('test', './...', '-count=1') | Out-Null
    Say 'Core tests passed'
} else { Say 'Core tests skipped (-SkipTests)' }

if (-not $Push -and -not $ImageTag) {
    Say 'Plan only (no -Push): nothing was changed. Re-run with -Push (and -Deploy) to release.'
    exit 0
}

# ---- 3. Core tag + Server pin -> push (CI builds the image) -----------------------------------------------------
if (-not $ImageTag) {
    Invoke-Git $core @('tag', '-f', $tag, $coreSha) | Out-Null
    Say "pushing Core main + $tag"
    Invoke-Git $core @('push', $Remote, 'main') | Out-Null
    Invoke-Git $core @('push', '-f', $Remote, "refs/tags/$tag") | Out-Null

    if ($oldHash -ne $core12) {
        # The workspace needs a replace for every pin so local builds use the local Core.
        Invoke-Tool $workspace 'go' @('work', 'edit', "-replace=$coreModule@$pin=./GameBond.Core") | Out-Null
        Invoke-Tool $server 'go' @('mod', 'edit', "-require=$coreModule@$pin") | Out-Null
        Invoke-Tool $server 'go' @('build', './...') | Out-Null
        Invoke-Tool $server 'go' @('vet', './fleet', './edge') | Out-Null
        Invoke-Tool $server 'go' @('test', './fleet', './edge', '-count=1') | Out-Null
        Invoke-Git $server @('add', 'go.mod') | Out-Null
        Invoke-Git $server @('commit', '-q', '-m', "pin Core $core12 ($((Invoke-Git $core @('log','-1','--format=%s','HEAD') | Select-Object -First 1).Trim()))") | Out-Null
    } else { Say 'Server already pins this Core commit' }
    $serverSha = (Invoke-Git $server @('rev-parse', 'HEAD') | Select-Object -First 1).Trim()
    Say "pushing Server $($serverSha.Substring(0,12)) (CI builds ${registry}:$serverSha)"
    Invoke-Git $server @('push', $Remote, 'main') | Out-Null
    $ImageTag = $serverSha
}
$image = "${registry}:$ImageTag"
if ($ImageTag -notmatch '^[0-9a-f]{40}$') { Fail "image tag '$ImageTag' is not a 40-hex commit" }

if (-not $Deploy) {
    Say "Pushed. Image: $image   (re-run with -Deploy -ImageTag $ImageTag once CI has built it)"
    exit 0
}

# ---- 4. wait for the image, then deploy -------------------------------------------------------------------------
$first = $targets[0]
$deadline = (Get-Date).AddMinutes($WaitMinutes)
Say "waiting for $image (up to $WaitMinutes min)"
while ($true) {
    $r = Invoke-Ssh $first.deploy.host "docker manifest inspect $image >/dev/null 2>&1 && echo present"
    if ($r.Out -match 'present') { break }
    if ((Get-Date) -gt $deadline) { Fail "the image was not built within $WaitMinutes minutes; check the Gitea Actions run for GameBond.Server" }
    Start-Sleep -Seconds 15
}
Say 'image is in the registry'

$deployScript = Join-Path $PSScriptRoot 'deploy-exits.ps1'
$previous = @{}
foreach ($t in $targets) {
    $r = Invoke-Ssh $t.deploy.host "docker inspect -f '{{.Config.Image}}' $($t.deploy.container)"
    $previous[$t.name] = ($r.Out | Select-Object -First 1).Trim()
    Say "$($t.name) runs $($previous[$t.name])"
}
Say 'dry run of the apply'
& $deployScript -ImageTag $ImageTag -KeysDir $KeysDir -SshKeyPath $SshKeyPath -DryRun -OnlyNodes ($targets.name)
Say "applying to $(($targets.name) -join ', ') (restarts the server container)"
& $deployScript -ImageTag $ImageTag -KeysDir $KeysDir -SshKeyPath $SshKeyPath -OnlyNodes ($targets.name)
foreach ($t in $targets) {
    $prevTag = ($previous[$t.name] -split ':')[-1]
    Say "rollback for $($t.name): .\tools\release.ps1 -Deploy -ImageTag $prevTag -Nodes $($t.name)   (set the lane/config keys in fleet.json to what that image accepts first)"
}

# ---- 5. what the exits report now -------------------------------------------------------------------------------
foreach ($t in $targets) {
    $r = Invoke-Ssh $t.deploy.host "docker ps --filter name=$($t.deploy.container) --format '{{.Image}} {{.Status}}'; docker logs --tail 4 $($t.deploy.container) 2>&1 | tail -1"
    $lines = $r.Out -split "`n"
    Say "$($t.name): $($lines[0])"
    try {
        $j = $lines[-1] | ConvertFrom-Json
        $ro = $j.transport.reorder
        Say ("$($t.name): reorder flows=$($ro.Flows) skipped=$($ro.Skipped) lost=$($ro.Lost) rebased_flows=$($j.transport.reorder_rebased_flows)")
    } catch { Say "$($t.name): no status line yet" }
}

# ---- 6. client --------------------------------------------------------------------------------------------------
if ($BuildClient -or $InstallClient) {
    $sMod = Join-Path $speedify 'native-edge\go.mod'
    if ((Get-Content $sMod -Raw) -notmatch [regex]::Escape("$coreModule $pin")) {
        Invoke-Tool $workspace 'go' @('work', 'edit', "-replace=$coreModule@$pin=./GameBond.Core") | Out-Null
        Invoke-Tool (Join-Path $speedify 'native-edge') 'go' @('mod', 'edit', "-require=$coreModule@$pin") | Out-Null
        Invoke-Git $speedify @('add', 'native-edge/go.mod') | Out-Null
        Invoke-Git $speedify @('commit', '-q', '-m', "client: pin Core $core12") | Out-Null
    }
    Say 'building the client (gating tests)'
    & (Join-Path $speedify 'tools\build-client.ps1')
    if ($LASTEXITCODE -ne 0) { Fail 'client build or its gating tests failed; nothing was installed' }
    if ($InstallClient) {
        Say 'installing the client (restarts it; your connection drops for a few seconds)'
        & (Join-Path $speedify 'tools\install-client.ps1')
        $ok = $LASTEXITCODE -eq 0
        if ($ok) {
            Start-Sleep -Seconds 5
            $st = Get-Content (Join-Path $speedify '.runtime\userspace-status.json') -Raw | ConvertFrom-Json
            $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [double]$st.updated_at
            $pings = @($st.internet_ping.results | Where-Object { $_.ok }).Count
            Say ("client: status age {0:N1}s, pings ok {1}/3, exit {2}" -f $age, $pings, $st.exit.active)
            $ok = ($age -lt 5) -and ($pings -ge 2)
        }
        if (-not $ok) {
            Say 'client checks FAILED: rolling back to the previous build'
            & (Join-Path $speedify 'tools\install-client.ps1') -Rollback
            Fail 'the new client failed its checks and was rolled back'
        }
        Say 'client installed and verified'
    } else { Say 'client built and committed; run with -InstallClient to install it' }
}
Say 'done'
