# Synapse Builtin Check: Citrix Farm / Broker Services
$svcs = Get-Service -Name 'Citrix*' -ErrorAction SilentlyContinue
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: Citrix Farm`" services=$total|down=$down;1;1 Servicos Citrix: $($total - $down)/$total ativos"
