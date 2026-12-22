# Synapse Builtin Check: Windows Print Queues
if (-not (Get-Command Get-Printer -ErrorAction SilentlyContinue)) { exit 0 }
try { $prns = Get-Printer -ErrorAction Stop } catch { exit 0 }
if (-not $prns) { exit 0 }
$total = @($prns).Count
$err = @($prns | Where-Object { $_.PrinterStatus -match 'Error|PaperOut|Offline|Jammed' }).Count
$jobs = ($prns | Measure-Object -Property JobCount -Sum).Sum
if (-not $jobs) { $jobs = 0 }
$st = if ($err -gt 0) { 1 } else { 0 }
Write-Output "$st `"Synapse: Windows Printers`" printers=$total|errors=$err;1;3|jobs=$jobs;25;100 Impressoras: $total · Erros/Offline: $err · Fila: $jobs"
