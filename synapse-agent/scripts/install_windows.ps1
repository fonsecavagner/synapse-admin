#Requires -RunAsAdministrator
param(
    [string]$BinaryPath = ".\synapse-agent-windows-amd64.exe",
    [string]$ServerUrl = "",
    [string]$Token = "",
    [int]$Interval = 0,
    [string]$CaCert = "",
    [switch]$Insecure
)

$ErrorActionPreference = "Stop"
if ($Insecure) { throw "-Insecure foi removido: a verificação TLS é obrigatória; configure HTTPS e use -CaCert com a CA confiável para PKI privada/autoassinada." }
if (-not (Test-Path $BinaryPath)) {
    throw "Binário não encontrado: $BinaryPath"
}

# Blindagem (fase 1): binário, configuração, spool e plugins só podem ser
# alterados por SYSTEM/Administradores; usuários comuns ficam com leitura.
function Protect-AgentDirectory([string]$Path) {
    $system = (New-Object System.Security.Principal.SecurityIdentifier "S-1-5-18").Translate([System.Security.Principal.NTAccount]).Value
    $admins = (New-Object System.Security.Principal.SecurityIdentifier "S-1-5-32-544").Translate([System.Security.Principal.NTAccount]).Value
    $users  = (New-Object System.Security.Principal.SecurityIdentifier "S-1-5-32-545").Translate([System.Security.Principal.NTAccount]).Value
    & icacls.exe $Path /inheritance:r /grant:r "${system}:(OI)(CI)F" "${admins}:(OI)(CI)F" "${users}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Falha ao proteger as permissões de $Path." }
}

$InstallDir = Join-Path $env:ProgramFiles "SynapseAgent"
$DataDir = Join-Path $env:ProgramData "SynapseAgent"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Protect-AgentDirectory $InstallDir
Protect-AgentDirectory $DataDir

$TargetBin = Join-Path $InstallDir "synapse-agent.exe"
$ConfigPath = Join-Path $DataDir "config.json"

if ((Test-Path $ConfigPath) -and -not (Test-Path $TargetBin)) {
    throw "Configuração de agente existente, mas binário instalado ausente; abortando para não sobrescrever identidade/chaves."
}

# Upgrade path: validate and preserve the existing paired config; never re-enroll.
if ((Test-Path $ConfigPath) -and (Test-Path $TargetBin)) {
    & $TargetBin status --config $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Configuração existente inválida; binário e configuração não foram alterados." }
    $BackupBin = Join-Path $InstallDir "synapse-agent.exe.backup"
    $StagedBin = Join-Path $InstallDir "synapse-agent.exe.new"
    Copy-Item -Force $TargetBin $BackupBin
    & $TargetBin stop-service --config $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -Force $BackupBin
        throw "Não foi possível parar o serviço; atualização cancelada sem alterar o binário ou config.json."
    }
    Copy-Item -Force $BinaryPath $StagedBin
    Move-Item -Force $StagedBin $TargetBin
    & $TargetBin status --config $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Copy-Item -Force $BackupBin $TargetBin
        & $TargetBin start-service --config $ConfigPath | Out-Null
        throw "Binário novo incompatível; binário anterior restaurado e config.json preservado."
    }
    & $TargetBin start-service --config $ConfigPath | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Copy-Item -Force $BackupBin $TargetBin
        & $TargetBin start-service --config $ConfigPath | Out-Null
        throw "Não foi possível iniciar após a atualização; binário anterior restaurado."
    }
    Remove-Item -Force $BackupBin
    Write-Host "Agente atualizado sem novo pareamento; identidade, chaves e config.json foram preservados."
    Write-Host "Blindagem: permissões de $InstallDir e $DataDir restritas a SYSTEM/Administradores."
    exit 0
}

Copy-Item -Force $BinaryPath $TargetBin

if (-not $ServerUrl) {
    $ServerUrl = Read-Host "URL do servidor Synapse (ex.: https://monitor.empresa.com:8766)"
}
if (-not $Token) {
    $Token = Read-Host "Token único de pareamento"
}
if ($Interval -eq 0) {
    Write-Host "Intervalo de atualização:"
    Write-Host "  1) 30 segundos"
    Write-Host "  2) 1 minuto (padrão)"
    Write-Host "  3) 2 minutos"
    Write-Host "  4) 3 minutos"
    Write-Host "  5) 5 minutos"
    $opt = Read-Host "Opção [2]"
    switch ($opt) {
        "1" { $Interval = 30 }
        "30" { $Interval = 30 }
        "3" { $Interval = 120 }
        "120" { $Interval = 120 }
        "4" { $Interval = 180 }
        "180" { $Interval = 180 }
        "5" { $Interval = 300 }
        "300" { $Interval = 300 }
        default { $Interval = 60 }
    }
}

$argsList = @("enroll", "--server", $ServerUrl, "--token", $Token, "--interval", "$Interval", "--config", $ConfigPath)
if ($CaCert) { $argsList += @("--ca-cert", $CaCert) }

& $TargetBin @argsList
& $TargetBin install-service --config $ConfigPath
if ($LASTEXITCODE -ne 0) { throw "Falha ao instalar o serviço (veja a mensagem acima)." }
& $TargetBin start-service --config $ConfigPath
Write-Host "SynapseAgent instalado e iniciado como Serviço do Windows."
Write-Host "Blindagem: permissões de $InstallDir e $DataDir restritas a SYSTEM/Administradores."
