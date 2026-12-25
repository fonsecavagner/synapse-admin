# Synapse Builtin Check: Windows Antivirus / EDR
# Detecta Microsoft Defender, Sophos, Bitdefender, Kaspersky, ESET, CrowdStrike (Falcon) e SentinelOne.
# Fontes: Windows Security Center (root/SecurityCenter2), programas instalados (registro Uninstall),
# servicos em execucao e processos. Saida: <estado> "Synapse: Windows Antivirus" <perfdata> <resumo>
# Perfdata: "~" antes do limiar indica limiar MINIMO (alerta quando o valor fica no limiar ou abaixo).
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}

$vendors = [ordered]@{
  'Windows Defender' = @{ Label = 'Microsoft Defender'; Product = @('windows defender','microsoft defender'); Services = @('WinDefend'); Processes = @('MsMpEng') }
  'Sophos'           = @{ Label = 'Sophos'; Product = @('sophos'); Services = @('SAVService','savservice','SophosEndpointDefenseService','SophosSystemProtectionService','SophosFileScannerService','SophosHealthService','SophosCleanMService','SophosAutoUpdate'); Processes = @('SAVService','savservice','savonaccess','SophosFS','SophosHealth','SSPService') }
  'Bitdefender'      = @{ Label = 'Bitdefender'; Product = @('bitdefender'); Services = @('VSSERV','vsserv','BDAuxSvc','BDAgent','BitDefender Desktop Security'); Processes = @('vsserv','bdservicehost','bdagent','EPIntegrationService') }
  'Kaspersky'        = @{ Label = 'Kaspersky'; Product = @('kaspersky'); Services = @('AVP','Kaspersky Security Service'); Processes = @('avp') }
  'ESET'             = @{ Label = 'ESET'; Product = @('eset'); Services = @('ESET Service','ekrn','ERASvc'); Processes = @('ekrn') }
  'CrowdStrike'      = @{ Label = 'CrowdStrike Falcon'; Product = @('crowdstrike','falcon sensor'); Services = @('CSFalconService','CSFalconContainer','CrowdStrike Falcon'); Processes = @('CSFalconService','CSFalconContainer') }
  'SentinelOne'      = @{ Label = 'SentinelOne'; Product = @('sentinelone','sentinel agent'); Services = @('SentinelAgent','SentinelHelperService','SentinelStaticEngine','SentinelStaticEngineScanner','SentinelAgentWorker','SentinelServiceHost','SentinelDeviceControlService'); Processes = @('SentinelAgent','SentinelAgentWorker','SentinelStaticEngine','SentinelServiceHost') }
}

# --- Coletas (uma vez, com tempo limitado) ---------------------------------
$svcRunning = @{}
foreach ($s in @(Get-Service)) { if ("$($s.Status)" -eq 'Running') { $svcRunning[$s.Name] = $true } }
$procNames = @{}
foreach ($p in @(Get-Process)) { if ($p.ProcessName) { $procNames[$p.ProcessName] = $true } }
$installed = @()
foreach ($item in @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
  if ($item.DisplayName) { $installed += ([string]$item.DisplayName).Trim().ToLowerInvariant() }
}
$avProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -OperationTimeoutSec 3)
$defender = $null
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  try { $defender = Get-MpComputerStatus -ErrorAction Stop } catch { $defender = $null }
}

# --- Avaliacao por fabricante ----------------------------------------------
$active = New-Object System.Collections.ArrayList
$inactive = New-Object System.Collections.ArrayList
$maxAge = -1
foreach ($vendor in $vendors.Keys) {
  $v = $vendors[$vendor]
  $display = $null
  $detected = $false
  $realtime = $false
  $age = -1
  foreach ($prod in $avProducts) {
    $dn = ([string]$prod.displayName).Trim()
    $dnl = $dn.ToLowerInvariant()
    foreach ($pat in $v.Product) {
      if ($dnl.Contains($pat)) {
        $detected = $true
        if (-not $display) { $display = $dn }
        try {
          $hex = ([Convert]::ToString([int64]$prod.productState, 16)).PadLeft(6, '0')
          $b0 = [Convert]::ToInt32($hex.Substring(0, 2), 16)
          $b2 = [Convert]::ToInt32($hex.Substring(4, 2), 16)
          if ($b0 -eq 0x10 -or $b0 -eq 0x11) { $realtime = $true }
          if ($b2 -eq 0x00) { if ($age -lt 0) { $age = 0 } } elseif ($age -lt 14) { $age = 14 }
        } catch {}
        break
      }
    }
  }
  if (-not $display) {
    foreach ($pat in $v.Product) {
      $hit = $installed | Where-Object { $_.Contains($pat) } | Select-Object -First 1
      if ($hit) { $detected = $true; $display = $v.Label; break }
    }
  }
  foreach ($svc in $v.Services) { if ($svcRunning[$svc]) { $detected = $true; $realtime = $true; break } }
  if (-not $realtime) { foreach ($pr in $v.Processes) { if ($procNames[$pr]) { $detected = $true; $realtime = $true; break } } }
  if ($vendor -eq 'Windows Defender' -and $defender) {
    $detected = $true
    if (-not $display) { $display = 'Microsoft Defender' }
    if ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled) { $realtime = $true }
    $dAge = [int]$defender.AntivirusSignatureAge
    if ($dAge -ge 0) { $age = $dAge }
  }
  if (-not $detected) { continue }
  $name = if ($display) { $display.Trim() } else { $v.Label }
  if ($vendor -eq 'Windows Defender') { $name = 'Microsoft Defender' }
  if ($name.Length -gt 48) { $name = $name.Substring(0, 45) + '...' }
  if ($realtime) {
    if (-not $active.Contains($name)) { [void]$active.Add($name) }
    if ($age -gt $maxAge) { $maxAge = $age }
  } elseif (-not $inactive.Contains($name)) {
    [void]$inactive.Add($name)
  }
}
# Defender desligado porque outro antivirus/EDR assumiu nao e uma falha: nao lista como inativo.
$othersActive = @($active | Where-Object { $_ -ne 'Microsoft Defender' })
if ($othersActive.Count -gt 0) {
  $filtered = @($inactive | Where-Object { $_ -ne 'Microsoft Defender' })
  $inactive.Clear()
  foreach ($n in $filtered) { [void]$inactive.Add($n) }
}

# --- Estado e metricas ------------------------------------------------------
$activeCount = $active.Count
$st = 0
if ($activeCount -eq 0) { $st = 2 } elseif ($maxAge -gt 14) { $st = 2 } elseif ($maxAge -gt 7) { $st = 1 }
$perf = "av_active_products=$activeCount;~0;~0|av_enabled=$(if($activeCount -gt 0){1}else{0});~0;~0"
if ($maxAge -ge 0) { $perf += "|sig_age_days=$maxAge;7;14" }
if ($activeCount -gt 0) { $sum = 'Ativos: ' + ($active -join ', ') } else { $sum = 'Nenhum antivirus/EDR ativo detectado' }
if ($inactive.Count -gt 0) { $sum += ' · Inativos: ' + ($inactive -join ', ') }
if ($maxAge -ge 0) { $sum += " · Idade assinaturas: $maxAge dia(s)" }
if ($sum.Length -gt 400) { $sum = $sum.Substring(0, 397) + '...' }
Write-Output "$st `"Synapse: Windows Antivirus`" $perf $sum"
exit 0
