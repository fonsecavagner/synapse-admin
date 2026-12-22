# Synapse Builtin Check: Windows NIC Teaming / OS Bonding
if (-not (Get-Command Get-NetLbfoTeam -ErrorAction SilentlyContinue)) { exit 0 }
try { $teams = Get-NetLbfoTeam -ErrorAction Stop } catch { exit 0 }
if (-not $teams) { exit 0 }
$total = @($teams).Count
$degr = @($teams | Where-Object { $_.Status -ne 'Up' }).Count
$st = if ($degr -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: Windows NIC Teaming`" teams=$total|degraded=$degr;1;1 NIC Teams: $total · Degradados/Down: $degr"
