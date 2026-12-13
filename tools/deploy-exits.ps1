# Deploys the exits. Everything about the topology comes from fleet/fleet.json through `gbctl fleet apply`: this script
# only picks the image and runs it. There is no per-node setting here, so nothing in this file can make exits differ.
#   .\tools\deploy-exits.ps1 -ImageTag <40-char server commit> -KeysDir <dir with <node>.wg.key> [-DryRun] [-OnlyNodes ionos]
param(
    [Parameter(Mandatory)][string]$ImageTag,
    [Parameter(Mandatory)][string]$KeysDir,
    [string]$SshKeyPath = (Join-Path $env:USERPROFILE '.ssh\privkey_from_ppk'),
    [switch]$DryRun,
    [string[]]$OnlyNodes = @()
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$gbctl = Join-Path $env:TEMP 'gbctl-deploy.exe'
go build -o $gbctl ./cmd/gbctl
if ($LASTEXITCODE -ne 0) { throw 'gbctl build failed' }
$args = @('fleet', 'apply', '-f', 'fleet/fleet.json', '-keys', $KeysDir,
    '-image', "gitea.app.khosa.co/dan/gamebond-server:$ImageTag",
    '-ssh-args', "-i $($SshKeyPath -replace '\\','/')")
if ($DryRun) { $args += '-dry-run' }
if ($OnlyNodes.Count -gt 0) { $args += @('-only', ($OnlyNodes -join ',')) }
& $gbctl @args
if ($LASTEXITCODE -ne 0) { throw 'fleet apply failed' }
