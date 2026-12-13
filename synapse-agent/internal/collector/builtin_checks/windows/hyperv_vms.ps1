# Synapse Builtin Check: Hyper-V VMs
if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { exit 0 }
try { $vms = Get-VM -ErrorAction Stop } catch { exit 0 }
if (-not $vms) { exit 0 }
$total = @($vms).Count
$running = @($vms | Where-Object { $_.State -eq 'Running' }).Count
$off = $total - $running
Write-Output "0 `"Synapse: Hyper-V VMs`" vms_total=$total|vms_running=$running|vms_off=$off Hyper-V: $running/$total VMs em execucao ($off paradas)"
