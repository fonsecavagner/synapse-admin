# Synapse Builtin Check: Windows Antivirus (Defender / SecurityCenter2)
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $ok = ($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)
    $age = [int]$mp.AntivirusSignatureAge
    $st = if (-not $ok) { 2 } elseif ($age -gt 7) { 1 } else { 0 }
    Write-Output "$st `"Synapse: Windows Antivirus`" av_enabled=$(if($ok){1}else{0})|sig_age_days=$age;7;14 Windows Defender ativo=$ok · Idade assinaturas: $age dia(s)"
    exit 0
  } catch {}
}
