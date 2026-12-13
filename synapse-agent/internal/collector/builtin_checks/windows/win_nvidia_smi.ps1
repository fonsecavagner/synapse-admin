# Synapse Builtin Check: NVIDIA GPU (Windows)
$smi = Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue
if (-not $smi) { exit 0 }
$out = & $smi.Source --query-gpu=temperature.gpu,utilization.gpu --format=csv,noheader,nounits 2>$null
if (-not $out) { exit 0 }
$maxT = 0; $maxU = 0; $cnt = 0
foreach ($line in $out) {
  $parts = $line -split ','
  if ($parts.Count -ge 2) {
    $cnt++
    $t = [int]$parts[0].Trim(); $u = [int]$parts[1].Trim()
    if ($t -gt $maxT) { $maxT = $t }
    if ($u -gt $maxU) { $maxU = $u }
  }
}
if ($cnt -gt 0) {
  Write-Output "P `"Synapse: NVIDIA GPU`" gpu_max_temp_c=${maxT}C;80;90|gpu_util_pct=${maxU}%;90;98|gpu_count=$cnt GPUs: $cnt · Temp max: ${maxT}C · Util: ${maxU}%"
}
