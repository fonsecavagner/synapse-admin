# Synapse Builtin Check: Veeam Backup Services
$svcs = Get-Service -Name 'Veeam*' -ErrorAction SilentlyContinue
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: Veeam Backup`" veeam_services=$total|down=$down;1;1 Servicos Veeam: $($total - $down)/$total ativos"
