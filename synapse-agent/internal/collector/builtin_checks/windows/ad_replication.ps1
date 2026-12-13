# Synapse Builtin Check: Active Directory Replication
if (-not (Get-Command repadmin.exe -ErrorAction SilentlyContinue)) { exit 0 }
$svc = Get-Service -Name NTDS -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') { exit 0 }
$out = & repadmin.exe /replsummary /bysrc /bydest 2>$null
if (-not $out) { exit 0 }
$fails = 0
foreach ($line in $out) {
  if ($line -match '\s+(\d+)\s*/\s*(\d+)\s+(\d+)%') { $fails += [int]$Matches[1] }
}
$st = if ($fails -gt 0) { 2 } else { 0 }
Write-Output "$st `"Synapse: AD Replication`" repl_failures=$fails;1;1 Falhas de replicacao AD: $fails"
