# Read-only optional comparison on your own Windows PC.
# Open the Rust prototype beside the existing SmartRoute. No elevation, no network changes.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
function Get-GroupSnapshot {
    param([string]$RootName)
    $all = Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,Name -ErrorAction Stop
    $roots = @($all | Where-Object { $_.Name -ieq $RootName })
    $owned = [System.Collections.Generic.HashSet[int]]::new()
    foreach($r in $roots) { [void]$owned.Add([int]$r.ProcessId) }
    do {
        $changed = $false
        foreach($p in $all) {
            if ($owned.Contains([int]$p.ParentProcessId) -and $owned.Add([int]$p.ProcessId)) { $changed=$true }
        }
    } while($changed)
    $rows = foreach($id in $owned) {
        try {
            $proc=Get-Process -Id $id -ErrorAction Stop
            $created=$proc.StartTime.ToUniversalTime().Ticks
            [pscustomobject]@{ key="$id`:$created"; name=$proc.ProcessName; working=[long]$proc.WorkingSet64; private=[long]$proc.PrivateMemorySize64; cpu=[double]$proc.TotalProcessorTime.TotalSeconds }
        } catch { } # Process may have exited or may be inaccessible.
    }
    [pscustomobject]@{ roots=$roots.Count; expected=$owned.Count; rows=@($rows) }
}
function Measure-Owned {
    param($Before,$After,[double]$Elapsed,[bool]$ExcludeCores)
    $previous=@{}; foreach($p in $Before.rows){$previous[$p.key]=$p}
    $rows=@($After.rows | Where-Object { -not $ExcludeCores -or $_.name -notin @('mihomo','xray') })
    $matched=@($rows | Where-Object { $previous.ContainsKey($_.key) })
    if($After.roots -eq 0 -or $rows.Count -eq 0){return @{status='not_running_or_not_readable'}}
    $cpu=0.0;foreach($p in $matched){$cpu += [Math]::Max(0,$p.cpu-$previous[$p.key].cpu)}
    @{status=if($After.expected -eq $After.rows.Count){'ok'}else{'partial_access'}; processes=$rows.Count; working_set_mib=[Math]::Round((($rows|Measure-Object -Property working -Sum).Sum/1MB),2); private_mib=[Math]::Round((($rows|Measure-Object -Property private -Sum).Sum/1MB),2); cpu_one_core_percent=[Math]::Round(100*$cpu/$Elapsed,2); matched_processes=$matched.Count}
}
try {
    $s1=Get-GroupSnapshot 'SmartRoute.exe';$r1=Get-GroupSnapshot 'SmartRoute-Rust-Prototype.exe';$timer=[System.Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Seconds 5
    $s2=Get-GroupSnapshot 'SmartRoute.exe';$r2=Get-GroupSnapshot 'SmartRoute-Rust-Prototype.exe';$timer.Stop();$elapsed=$timer.Elapsed.TotalSeconds
    [ordered]@{schema=1;scope='Read-only approximate comparison, current SmartRoute host vs offline demo. Core processes excluded from host-only line. Working set sum may double-count shared pages. Private bytes measure private committed memory.';sampling_seconds=[Math]::Round($elapsed,2);installed_total=(Measure-Owned $s1 $s2 $elapsed $false);installed_without_mihomo_xray=(Measure-Owned $s1 $s2 $elapsed $true);prototype=(Measure-Owned $r1 $r2 $elapsed $false)} | ConvertTo-Json -Depth 4
} catch { Write-Output '{"status":"unavailable","reason":"Windows process information inaccessible"}' }
