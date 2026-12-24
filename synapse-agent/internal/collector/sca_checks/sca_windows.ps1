# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Synapse Security Configuration Assessment (SCA) - coletor Windows.
# Somente leitura: lê Registro, serviços, Defender, Firewall e políticas locais
# conforme regras declarativas enviadas pelo servidor (protocolo TSV idêntico ao
# coletor Unix). Não recebe nem executa código: nenhum campo é avaliado como
# script (sem Invoke-Expression / ScriptBlock.Create).
#
# Entrada (stdin), uma regra por bloco terminado em END:
#   RULE <id> <kind>        KEY <nome> <esperado|esperado2>   ...   END
# Saída: OBS <id> <item> | RESULT <id> <PASS|FAIL|UNKNOWN> <detalhe> | DONE <n>

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$TAB = [string][char]9
$US = [string][char]29

function San([string]$s) {
    if ($null -eq $s) { return '' }
    $t = ($s -replace "[\x00-\x1f]", ' ')
    if ($t.Length -gt 280) { $t = $t.Substring(0, 280) }
    return $t.Trim()
}
function Out-Result([string]$id, [string]$st, [string]$detail) {
    [Console]::Out.WriteLine("RESULT`t$id`t$st`t" + (San $detail))
}
function Out-Obs([string]$id, [string]$item) {
    if ($item.Length -gt 120) { $item = $item.Substring(0, 120) }
    [Console]::Out.WriteLine("OBS`t$id`t" + (San $item))
}
function Get-RegValue([string]$path, [string]$name) {
    $v = (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction SilentlyContinue).$name
    return $v
}
function Test-Expect([string]$current, [string]$expected) {
    if ($null -eq $current -or [string]::IsNullOrEmpty([string]$current)) { return $null }   # ausente
    foreach ($e in $expected.Split('|')) {
        if ($e.StartsWith('~')) {
            $r = $e.Substring(1).Split(':')
            $n = 0
            if ([int]::TryParse([string]$current, [ref]$n) -and $n -ge [int]$r[0] -and $n -le [int]$r[1]) { return $true }
        } elseif ([string]$current -ieq $e) { return $true }
    }
    return $false
}

# Chaves avaliadas por kind. Mapeamentos fixos (não vêm da rede).
$script:MAP = @{
    'win_defender'          = @{ 'DisableRealtimeMonitoring' = @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; e = '0' }
                                 'DisableBehaviorMonitoring' = @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; e = '0' }
                                 'DisableScriptScanning' = @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; e = '0' }
                                 'PUAProtection' = @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; e = '1|2' }
                                 'SignatureAgeDays' = @{ special = 'sig'; e = '~0:7' } }
    'win_firewall'          = @{ 'DomainProfile_EnableFirewall' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile'; e = '1' }
                                 'StandardProfile_EnableFirewall' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'; e = '1' }
                                 'PublicProfile_EnableFirewall' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'; e = '1' } }
    'win_smb1'              = @{ 'SMB1' = @{ special = 'smb1'; e = '0|false' } }
    'win_rdp'               = @{ 'fDenyTSConnections' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; e = '1' }
                                 'UserAuthentication' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; e = '1'; when = @{ fDenyTSConnections = '0' } } }
    'win_uac'               = @{ 'EnableLUA' = @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; e = '1' }
                                 'ConsentPromptBehaviorAdmin' = @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; e = '1|2' } }
    'win_null_sessions'     = @{ 'RestrictAnonymous' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; e = '1' }
                                 'RestrictAnonymousSAM' = @{ p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; e = '1' } }
    'win_llmnr'             = @{ 'EnableMulticast' = @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; e = '0' } }
    'win_legal_notice'      = @{ 'LegalNoticeCaption' = @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; e = 'required' }
                                 'LegalNoticeText' = @{ p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; e = 'required' } }
    'win_password_policy'   = @{ 'MinimumPasswordLength' = @{ special = 'minlen'; e = '~14:128' }
                                 'LockoutDuration' = @{ special = 'lockdur'; e = '~1:15' }
                                 'LockoutBadCount' = @{ special = 'lockcnt'; e = '~1:5' }
                                 'LockoutObservationWindow' = @{ special = 'lockobs'; e = '~1:30' } }
    'win_dangerous_services'= @{ 'TlntSvr' = @{ special = 'svc'; e = 'Disabled' }
                                 'RemoteRegistry' = @{ special = 'svc'; e = 'Disabled|Manual' } }
}

function Invoke-Special([string]$special, [string]$key, [hashtable]$spec) {
    switch ($special) {
        'sig' {
            $mp = Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue
            if (-not $mp) {
                # Fallback sem módulo Defender (Registro): DisableAntiSpyware ausente/0 = ativo.
                $da = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'DisableAntiSpyware'
                $dr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware'
                if ($da -eq 1 -or $dr -eq 1) { return @{ status = 'FAIL'; detail = 'Defender desativado (Registro DisableAntiSpyware=1)' } }
                $su = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Signature Updates' 'SignatureUpdateTimestampVerified'
                if ($null -ne $su) {
                    $age = [int](([DateTime]::UtcNow - [DateTime]::FromFileTime([int64]$su)).TotalDays)
                    if ($age -gt 7) { return @{ status = 'FAIL'; detail = "Assinaturas com $age dias" } }
                }
                return @{ status = 'PASS'; detail = 'Defender não desativado (verificado pelo Registro)' }
            }
            $st = Get-MpComputerStatus
            if (-not $st) { return @{ status = 'UNKNOWN'; detail = 'Defender não acessível (política de proteção tamper/GPO)' } }
            $parts = @()
            $ok = $true
            if ($st.AntivirusEnabled -ne $true) { $ok = $false; $parts += 'Antivírus desativado' }
            if ($st.RealTimeProtectionEnabled -ne $true) { $ok = $false; $parts += 'Proteção em tempo real desativada' }
            $age = $st.AntivirusSignatureAge
            if ($null -eq $age) { $ok = $false; $parts += 'Idade da assinatura desconhecida' } elseif ($age -gt 7) { $ok = $false; $parts += "Assinaturas com $age dias" }
            if ($ok) { return @{ status = 'PASS'; detail = 'Defender ativo, RTP ativo e assinaturas atualizadas' } }
            return @{ status = 'FAIL'; detail = ($parts -join '; ') }
        }
        'smb1' {
            $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
            $s = $null
            if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) { $s = (Get-SmbServerConfiguration).EnableSMB1Protocol }
            if ($null -ne $s -and $s -eq $true) { return @{ status = 'FAIL'; detail = 'SMB1 habilitado no servidor' } }
            if ($null -eq $s -and $v -ne 0) { return @{ status = 'FAIL'; detail = "SMB1 sem desativação explícita (SMB1=$v)" } }
            return @{ status = 'PASS'; detail = 'SMB1 desativado' }
        }
        { $_ -in 'minlen','lockdur','lockcnt','lockobs' } {
            $na = (& net.exe accounts 2>$null | Out-String)
            if (-not $na -or $na -notmatch '(\d)') { return @{ status = 'UNKNOWN'; detail = 'net accounts indisponível' } }
            $label = switch ($special) {
                'minlen'  { '(?i)(?:comprimento|length)[^\d]*(\d+)' }
                'lockdur' { '(?i)(?:bloqueio|lockout)[^\n]*?(?:duração|duration)[^\d]*(\d+)' }
                'lockcnt' { '(?i)(?:limite|threshold)[^\d]*(\d+)' }
                'lockobs' { '(?i)(?:observação|observation)[^\d]*(\d+)' }
            }
            $m = [regex]::Match($na, $label)
            if (-not $m.Success) { return @{ status = 'UNKNOWN'; detail = 'Valor não localizado na saída de net accounts' } }
            $val = [int]$m.Groups[1].Value
            return @{ value = $val; status = $null }
        }
        'svc' {
            $sv = Get-Service -Name $key -ErrorAction SilentlyContinue
            if (-not $sv) { return @{ status = 'PASS'; detail = "$key não instalado" } }
            $st = $sv.Status; $start = (Get-Service -Name $key).StartType
            if ($st -ne 'Stopped') { return @{ status = 'FAIL'; detail = "$key em execução" } }
            return @{ value = [string]$start; status = $null }
        }
    }
    return @{ status = 'UNKNOWN'; detail = 'Critério sem implementação' }
}

$script:IsWindowsHost = ($env:OS -eq 'Windows_NT')
function Run-Rule([string]$id, [string]$kind, $keys) {
    if (-not $script:IsWindowsHost) { Out-Result $id 'UNKNOWN' 'Coletor SCA Windows executado fora do Windows'; return }
    if ($kind -eq 'win_guest') {
        $g = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
        if (-not $g) { Out-Result $id 'PASS' 'Conta Guest não encontrada ou removida'; return }
        if ($g.Enabled) { Out-Result $id 'FAIL' 'Conta Guest habilitada' } else { Out-Result $id 'PASS' 'Conta Guest desabilitada' }
        return
    }
    if ($kind -eq 'win_bitlocker') {
        if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { Out-Result $id 'UNKNOWN' 'Get-BitLockerVolume indisponível (edição sem BitLocker ou cmdlet ausente)'; return }
        $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
        if (-not $v) { Out-Result $id 'UNKNOWN' 'Não foi possível ler o volume C:'; return }
        if ([string]$v.ProtectionStatus -eq 'On') { Out-Result $id 'PASS' 'BitLocker ativo em C:' } else { Out-Result $id 'FAIL' "C: sem proteção BitLocker (ProtectionStatus=$($v.ProtectionStatus))" }
        return
    }
    if ($kind -eq 'win_local_admins') {
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $grp = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $group = [ADSI]"WinNT://$env:COMPUTERNAME/$grp,group"
        $names = @()
        foreach ($m in $group.psbase.Invoke('Members')) {
            $n = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null)
            $names += [string]$n
        }
        $ok = @('Administrator', 'Administrador', 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'SYSTEM', $grp, 'DnsAdmins')
        $extra = @()
        foreach ($n in $names) {
            if (-not ($ok | Where-Object { $n -ieq $_ -or $n.EndsWith('\' + $_) })) { $extra += $n }
        }
        if ($extra.Count -gt 0) {
            foreach ($e in ($extra | Select-Object -First 40)) { Out-Obs $id "conta:$e" }
            Out-Result $id 'FAIL' ("Contas locais com privilégio de administrador: " + ($extra -join ', '))
        } else { Out-Result $id 'PASS' 'Somente grupos e contas administrativas padrão' }
        return
    }
    $map = $script:MAP[$kind]
    if (-not $map) { Out-Result $id 'UNKNOWN' "Critério não suportado nesta plataforma ($kind)"; return }
    $fails = @(); $unk = @(); $cache = @{}
    :ruleKeys foreach ($k in $keys) {
        $spec = $map[$k.Key]
        if (-not $spec) { $unk += "$($k.Key)(sem mapeamento)"; continue }
        $cur = $null
        if ($spec.special) {
            if (-not $cache.ContainsKey($spec.special + '|' + $k.Key)) {
                try { $cache[$spec.special + '|' + $k.Key] = Invoke-Special $spec.special $k.Key $spec }
                catch { $cache[$spec.special + '|' + $k.Key] = @{ status = 'UNKNOWN'; detail = 'Falha ao consultar o critério' } }
            }
            $res = $cache[$spec.special + '|' + $k.Key]
            if ($res.status -eq 'PASS') { continue }
            if ($res.status -eq 'FAIL') { $fails += $res.detail; continue }
            if ($res.status -eq 'UNKNOWN') { $unk += "$($k.Key): $($res.detail)"; continue }
            $cur = $res.value
        } else {
            $cur = Get-RegValue $spec.p $k.Key
            if ($spec.e -eq 'required') {
                if ([string]::IsNullOrWhiteSpace([string]$cur)) { $fails += "$($k.Key) vazio" }
                continue
            }
            if ($spec.when) {
                foreach ($wn in $spec.when.Keys) {
                    $wv = Get-RegValue $map[$wn].p $wn
                    if ([string]$wv -ne $spec.when[$wn]) { continue ruleKeys }   # condição não se aplica
                }
            }
        }
        $t = Test-Expect $cur $spec.e
        if ($null -eq $t) { $unk += "$($k.Key) não definido"; continue }
        if ($t -eq $false) { $fails += "$($k.Key)=$cur (esperado $($spec.e))" }
    }
    if ($fails.Count -gt 0) { Out-Result $id 'FAIL' ("Fora do esperado: " + ($fails -join '; ')) }
    elseif ($unk.Count -gt 0) { Out-Result $id 'UNKNOWN' ("Sem valor explícito: " + ($unk -join '; ')) }
    else { Out-Result $id 'PASS' 'Configuração conforme' }
}

$rid = ''; $kind = ''; $keys = New-Object System.Collections.ArrayList; $count = 0
while ($null -ne ($line = [Console]::In.ReadLine())) {
    $p = $line.Split($TAB)
    switch ($p[0]) {
        'RULE' { $rid = $p[1]; $kind = $p[2]; $keys.Clear() }
        'KEY'  { [void]$keys.Add(@{ Key = $p[1]; Exp = $p[2] }) }
        'END'  {
            try { Run-Rule $rid $kind $keys }
            catch { Out-Result $rid 'UNKNOWN' 'Falha interna ao avaliar o critério' }
            $count++; $rid = ''
        }
    }
}
[Console]::Out.WriteLine("DONE`t$count")
exit 0
