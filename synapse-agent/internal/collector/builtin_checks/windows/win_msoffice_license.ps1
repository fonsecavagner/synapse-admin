# Synapse Builtin Check: Microsoft Office License Status
try {
  $lic = Get-CimInstance SoftwareLicensingProduct -ErrorAction Stop | Where-Object { $_.PartialProductKey -and $_.Name -like '*Office*' } | Select-Object -First 1
} catch { exit 0 }
if (-not $lic) { exit 0 }
$ok = ($lic.LicenseStatus -eq 1)
$st = if ($ok) { 0 } else { 1 }
Write-Output "$st `"Synapse: MS Office License`" licensed=$(if($ok){1}else{0}) $($lic.Name): $(if($ok){'Licenciado'}else{'Status ' + $lic.LicenseStatus})"
