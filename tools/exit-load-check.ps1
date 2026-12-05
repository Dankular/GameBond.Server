<#
.SYNOPSIS
  Samples an exit's runtime stats twice and flags allocation/GC saturation (the failure behind the 2026-12 ionos
  jitter: ~230 MB/s garbage, a GC pass per second, heap near the container limit). Read-only.
.EXAMPLE
  tools\exit-load-check.ps1                # ionos, 10 s window
  tools\exit-load-check.ps1 -Host 138.199.201.16 -HostKey 'SHA256:...' -Container gamebond-native-server-1
#>
param(
    [string]$ExitHost = '194.164.124.139',
    [string]$HostKey = 'SHA256:GHgyVmHR0Z2nG2SOW9gdB5VFG5q/c+GvKAseDnEqAR4',
    [string]$Container = 'gamebond-exit-server-1',
    [string]$SshKeyPath = (Join-Path $env:USERPROFILE 'Desktop\privkey.ppk'),
    [int]$WindowSeconds = 10,
    [double]$MaxAllocMBps = 60,
    [double]$MaxGcPerSecond = 1.5,
    [double]$MaxHeapFraction = 0.6
)
$ErrorActionPreference = 'Stop'
$plink = 'C:\Program Files (x86)\PuTTY\plink.exe'
$remote = @"
snap(){ docker logs --tail 1 $Container 2>&1 | python3 -c "
import sys,json
d=json.loads(sys.stdin.readline()); r=d['runtime']
print(r['total_alloc_bytes'],r['num_gc'],r['heap_alloc_bytes'],r['memory_limit_bytes'])"; }
a=`$(snap); sleep $WindowSeconds; b=`$(snap); echo "`$a `$b"
"@
$line = & $plink -batch -i $SshKeyPath -hostkey $HostKey "root@$ExitHost" $remote 2>&1 | Select-Object -Last 1
$v = "$line".Trim() -split '\s+' | ForEach-Object { [double]$_ }
if ($v.Count -ne 8) { throw "unexpected probe output: $line" }
$allocMBps = ($v[4] - $v[0]) / 1MB / $WindowSeconds
$gcPerSec  = ($v[5] - $v[1]) / $WindowSeconds
$heapFrac  = [math]::Max($v[2], $v[6]) / $v[7]
'{0}: alloc {1:N1} MB/s (max {2}), GC {3:N2}/s (max {4}), heap {5:P0} of limit (max {6:P0})' -f $ExitHost, $allocMBps, $MaxAllocMBps, $gcPerSec, $MaxGcPerSecond, $heapFrac, $MaxHeapFraction
$bad = @()
if ($allocMBps -gt $MaxAllocMBps) { $bad += 'allocation rate' }
if ($gcPerSec -gt $MaxGcPerSecond) { $bad += 'GC rate' }
if ($heapFrac -gt $MaxHeapFraction) { $bad += 'heap size' }
if ($bad) { Write-Host ('SATURATED: ' + ($bad -join ', ')) -ForegroundColor Red; exit 2 }
Write-Host 'OK' -ForegroundColor Green
