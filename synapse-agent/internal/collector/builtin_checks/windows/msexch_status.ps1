# Synapse Builtin Check: Microsoft Exchange Services
$svcs = Get-Service -Name 'MSExchange*' -ErrorAction SilentlyContinue | Where-Object { $_.StartType -eq 'Automatic' }
if (-not $svcs) { exit 0 }
$total = @($svcs).Count
$down = @($svcs | Where-Object { $_.Status -ne 'Running' }).Count
$st = if ($down -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: MS Exchange`" services_total=$total|services_down=$down;1;1 Servicos automaticos Exchange: $($total - $down)/$total ativos"
