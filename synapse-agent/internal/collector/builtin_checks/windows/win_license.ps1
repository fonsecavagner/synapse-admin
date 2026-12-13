# Synapse Builtin Check: Windows Activation License
try {
  $lic = Get-CimInstance SoftwareLicensingProduct -ErrorAction Stop | Where-Object { $_.PartialProductKey -and $_.ApplicationId -eq '55c92734-d682-4d71-98e3-d6ec3f16059f' } | Select-Object -First 1
} catch { exit 0 }
if (-not $lic) { exit 0 }
$ok = ($lic.LicenseStatus -eq 1)
$st = if ($ok) { 0 } else { 2 }
$txt = if ($ok) { "Licenciado" } else { "Nao licenciado (status $($lic.LicenseStatus))" }
Write-Output "$st `"Synapse: Windows License`" licensed=$(if($ok){1}else{0}) Windows: $txt"
