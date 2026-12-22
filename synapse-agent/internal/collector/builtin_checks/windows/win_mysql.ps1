# Synapse Builtin Check: MySQL / MariaDB Services (Windows)
$svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(MySQL|MariaDB)' }
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: MySQL Server`" instances=$total|down=$down;1;1 Instancias MySQL/MariaDB: $($total - $down)/$total ativas"
