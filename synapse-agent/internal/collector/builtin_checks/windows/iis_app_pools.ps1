# Synapse Builtin Check: IIS Application Pools
$svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if (-not $svc) { exit 0 }
try { Import-Module WebAdministration -ErrorAction Stop } catch { exit 0 }
$pools = Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue
if (-not $pools) { exit 0 }
$total = 0; $stopped = 0
foreach ($p in $pools) {
  $total++
  if ($p.State -ne 'Started') { $stopped++ }
}
$st = if ($stopped -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: IIS App Pools`" total_pools=$total|stopped_pools=$stopped;1;1 IIS App Pools: $total total · $stopped parados"
