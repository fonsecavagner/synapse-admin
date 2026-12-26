# Synapse Builtin Check: Hyper-V VMs
if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { exit 0 }
try {
    $vms = @(Get-VM -ErrorAction Stop)
} catch {
    Write-Output '3 "Synapse: Hyper-V VMs" - Consulta Hyper-V indisponivel (permissao ou servico)'
    exit 0
}
$total = $vms.Count
$states = @{}
$maxCpuUsage = 0
$memoryAssignedBytes = [long]0
foreach ($vm in $vms) {
    $state = [string]$vm.State
    if (-not $states.ContainsKey($state)) { $states[$state] = 0 }
    $states[$state]++
    $cpuUsage = [int]$vm.CPUUsage
    if ($cpuUsage -gt $maxCpuUsage) { $maxCpuUsage = $cpuUsage }
    $memoryAssignedBytes += [long]$vm.MemoryAssigned
}
$running = [int]$states['Running']
$off = [int]$states['Off']
$saved = [int]$states['Saved']
$paused = [int]$states['Paused']
$other = [Math]::Max(0, $total - $running - $off - $saved - $paused)
$checkpoints = ''
if (Get-Command Get-VMSnapshot -ErrorAction SilentlyContinue) {
    try {
        $cutoff = (Get-Date).AddDays(-7)
        $oldSnapshots = @(Get-VMSnapshot -ErrorAction Stop | Where-Object { $_.CreationTime -lt $cutoff }).Count
        $checkpoints = "|checkpoints_old=$oldSnapshots"
    } catch {
        # Keep VM state checks when checkpoint inventory is unavailable.
    }
}
Write-Output "0 `"Synapse: Hyper-V VMs`" vms_total=$total|vms_running=$running|vms_off=$off|vms_saved=$saved|vms_paused=$paused|vms_other=$other|vms_cpu_usage_max_percent=$maxCpuUsage|vms_memory_assigned_bytes=$memoryAssignedBytes$checkpoints Hyper-V: $running/$total em execucao; desligadas=$off; salvas=$saved; pausadas=$paused; outros=$other"
