# Synapse Builtin Check: Arcserve Backup Services
$svcs = Get-Service -Name 'CAS*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Arcserve*' }
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: Arcserve Backup`" services=$total|down=$down;1;1 Servicos Arcserve: $($total - $down)/$total ativos"
