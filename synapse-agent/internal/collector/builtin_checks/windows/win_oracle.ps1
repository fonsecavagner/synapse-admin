# Synapse Builtin Check: Oracle DB Services (Windows)
$svcs = Get-Service -Name 'OracleService*' -ErrorAction SilentlyContinue
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: Oracle DB`" instances=$total|down=$down;1;1 Instancias Oracle: $($total - $down)/$total ativas"
