# Synapse Builtin Check: Windows DHCP Server Scopes
if (-not (Get-Command Get-DhcpServerv4ScopeStatistics -ErrorAction SilentlyContinue)) { exit 0 }
try { $stats = Get-DhcpServerv4ScopeStatistics -ErrorAction Stop } catch { exit 0 }
if (-not $stats) { exit 0 }
$maxPct = 0.0; $cnt = 0
foreach ($s in $stats) {
  $cnt++
  if ([double]$s.PercentageInUse -gt $maxPct) { $maxPct = [double]$s.PercentageInUse }
}
$pctStr = [math]::Round($maxPct, 1)
Write-Output "P `"Synapse: Windows DHCP Pools`" max_scope_pct=$pctStr%;80;95|scopes=$cnt Escopos DHCP: $cnt · Maior ocupacao: $pctStr%"
