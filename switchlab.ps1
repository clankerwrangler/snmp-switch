#!/usr/bin/env pwsh
# Interactive and CLI Docker launcher for Switch Lab (pure PowerShell 5.1+ / 7+, no host Python).
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:EnvFilename = '.env'
$script:OverrideFilename = 'compose.multi.override.yaml'
$script:DefaultComposeFile = 'compose.yaml'
$script:HostComposeFile = 'compose.host.yaml'
$script:BridgeComposeFile = "$($script:DefaultComposeFile):$($script:OverrideFilename)"
$script:DefaultDataDir = './data'
$script:DefaultKeyDir = './secrets'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:EmDash = [char]0x2014

$script:ResetPasswordPy = @'
import sqlite3, sys
db, display = sys.argv[1], sys.argv[2]
try:
    conn = sqlite3.connect(db, timeout=5.0)
    try:
        if not conn.execute('SELECT 1 FROM sqlite_master WHERE type = ? AND name = ?', ('table', 'kv')).fetchone():
            sys.stderr.write('Error: ' + display + ' does not contain a Switch Lab kv table.\n')
            raise SystemExit(1)
        with conn:
            removed = conn.execute('DELETE FROM kv WHERE key = ?', ('admin_hash',)).rowcount
    finally:
        conn.close()
except (sqlite3.Error, OSError) as exc:
    sys.stderr.write('Error: could not update ' + display + ': ' + str(exc) + ' (check file permissions or stop Switch Lab and retry).\n')
    raise SystemExit(1)
if removed:
    print('Cleared administrator password in ' + display + ' (switch configuration preserved).')
    print('Open the Switch Lab UI to set a new administrator password.')
else:
    print('No administrator password was set in ' + display + ' (first-run setup is already active).')
'@

function Write-UsageError {
    param([string]$Message)
    [Console]::Error.WriteLine("Error: $Message")
    exit 2
}

function Write-RuntimeError {
    param([string]$Message)
    [Console]::Error.WriteLine("Error: $Message")
    exit 1
}

function Test-IsLinuxPlatform {
    return (Test-Path Variable:IsLinux) -and [bool]$IsLinux
}

function Test-IsInteractiveInput {
    try {
        return -not [Console]::IsInputRedirected
    } catch {
        return $false
    }
}

function Read-TextFileUtf8 {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
}

function Write-TextFileUtf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $normalized = $Content.Replace("`r`n", "`n").Replace("`r", "`n")
    [System.IO.File]::WriteAllText($Path, $normalized, $script:Utf8NoBom)
}

function Get-LocalIPv4 {
    $sock = $null
    try {
        $sock = New-Object System.Net.Sockets.Socket(
            [System.Net.Sockets.AddressFamily]::InterNetwork,
            [System.Net.Sockets.SocketType]::Dgram,
            [System.Net.Sockets.ProtocolType]::Udp
        )
        $sock.Connect('192.0.2.1', 80)
        $ep = [System.Net.IPEndPoint]$sock.LocalEndPoint
        $ip = $ep.Address
        if ($null -ne $ip -and -not [System.Net.IPAddress]::IsLoopback($ip) -and $ip.ToString() -ne '0.0.0.0') {
            return $ip.ToString()
        }
    } catch {
    } finally {
        if ($null -ne $sock) {
            $sock.Dispose()
        }
    }
    return '127.0.0.1'
}

function Test-StrictIPv4 {
    param([string]$Text)
    if ($Text -notmatch '^(\d+)\.(\d+)\.(\d+)\.(\d+)$') {
        return $false
    }
    for ($i = 1; $i -le 4; $i++) {
        $oct = $Matches[$i]
        if ($oct.Length -gt 1 -and $oct.StartsWith('0')) {
            return $false
        }
        if ($oct.Length -gt 3) {
            return $false
        }
        $val = [int]$oct
        if ($val -lt 0 -or $val -gt 255) {
            return $false
        }
    }
    $parsed = $null
    return [System.Net.IPAddress]::TryParse($Text, [ref]$parsed) -and ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork)
}

function Assert-IPv4 {
    param(
        [string]$Raw,
        [string]$Label = 'IP address'
    )
    $text = $Raw.Trim()
    if (-not (Test-StrictIPv4 $text)) {
        Write-UsageError "Invalid ${Label}: '$Raw'"
    }
    return $text
}

function Assert-Port {
    param(
        [string]$Raw,
        [string]$Label = 'port'
    )
    $text = $Raw.Trim()
    if ($text -notmatch '^\d+$') {
        Write-UsageError "Invalid ${Label}: '$Raw'"
    }
    $stripped = $text.TrimStart('0')
    if ([string]::IsNullOrEmpty($stripped)) {
        $stripped = '0'
    }
    if ($stripped.Length -gt 5) {
        Write-UsageError "Invalid ${Label} (must be 1-65535): $stripped"
    }
    $port = [int]$stripped
    if ($port -lt 1 -or $port -gt 65535) {
        Write-UsageError "Invalid ${Label} (must be 1-65535): $port"
    }
    return $port
}

function Assert-RestartPolicy {
    param([string]$Raw)
    $policy = $Raw.Trim()
    if ($policy -ne 'no' -and $policy -ne 'unless-stopped') {
        Write-UsageError "Invalid restart policy '$Raw'; choose from: no, unless-stopped"
    }
    return $policy
}

function Test-ValidPrefix {
    param([string]$Text)
    if ($Text -notmatch '^\d+$') {
        return $false
    }
    if ($Text.Length -gt 1 -and $Text.StartsWith('0')) {
        return $false
    }
    if ($Text.Length -gt 2) {
        return $false
    }
    $pfx = [int]$Text
    return ($pfx -ge 0 -and $pfx -le 32)
}

function ConvertFrom-HostIps {
    param([string]$Raw)
    $entries = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $Raw.Split(',')) {
        $token = $item.Trim()
        if ([string]::IsNullOrEmpty($token)) {
            continue
        }
        $parts = $token.Split('/')
        if ($parts.Count -lt 2) {
            Write-UsageError "Host IP must include CIDR prefix (e.g. 192.0.2.11/24): '$token'"
        }
        if ($parts.Count -ne 2 -or -not (Test-StrictIPv4 $parts[0]) -or -not (Test-ValidPrefix $parts[1])) {
            Write-UsageError "Invalid IPv4/prefix entry: '$token'"
        }
        $entries.Add("$($parts[0])/$($parts[1])")
    }
    return ,$entries.ToArray()
}

function ConvertFrom-BridgeIps {
    param([string]$Raw)
    $ips = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($item in $Raw.Split(',')) {
        $token = $item.Trim()
        if ([string]::IsNullOrEmpty($token)) {
            continue
        }
        $ipPart = $token
        if ($token.Contains('/')) {
            $parts = $token.Split('/')
            if ($parts.Count -ne 2 -or -not (Test-StrictIPv4 $parts[0]) -or -not (Test-ValidPrefix $parts[1])) {
                Write-UsageError "Invalid IPv4 address: '$token'"
            }
            $ipPart = $parts[0]
        } else {
            if (-not (Test-StrictIPv4 $ipPart)) {
                Write-UsageError "Invalid IPv4 address: '$token'"
            }
        }
        if ($seen.Add($ipPart)) {
            $ips.Add($ipPart)
        }
    }
    if ($ips.Count -eq 0) {
        Write-UsageError 'Provide at least one IPv4 address.'
    }
    return ,$ips.ToArray()
}

function Read-EnvFile {
    param([string]$Path)
    $values = @{}
    $text = Read-TextFileUtf8 $Path
    if ($null -eq $text) {
        return $values
    }
    foreach ($rawLine in ($text -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrEmpty($line) -or $line.StartsWith('#') -or -not $line.Contains('=')) {
            continue
        }
        $eqIdx = $line.IndexOf('=')
        $key = $line.Substring(0, $eqIdx).Trim()
        $val = $line.Substring($eqIdx + 1).Trim()
        if ($val.Length -ge 2) {
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        if (-not [string]::IsNullOrEmpty($key)) {
            $values[$key] = $val
        }
    }
    return $values
}

function Format-UpdatedEnv {
    param(
        [AllowNull()][string]$ExistingText,
        [System.Collections.Specialized.OrderedDictionary]$Updates,
        [string[]]$RemoveKeys = @()
    )
    $remaining = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($k in $Updates.Keys) {
        $remaining[$k] = [string]$Updates[$k]
    }
    $toRemove = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($rk in $RemoveKeys) {
        if (-not $remaining.Contains($rk)) {
            [void]$toRemove.Add($rk)
        }
    }
    $seenUpdated = New-Object 'System.Collections.Generic.HashSet[string]'
    $outLines = New-Object 'System.Collections.Generic.List[string]'

    if ($null -ne $ExistingText -and $ExistingText.Length -gt 0) {
        $normalized = $ExistingText.Replace("`r`n", "`n").Replace("`r", "`n")
        $lines = $normalized.Split("`n")
        $lineCount = $lines.Length
        if ($lineCount -gt 0 -and $normalized.EndsWith("`n")) {
            $lineCount = $lineCount - 1
        }
        for ($i = 0; $i -lt $lineCount; $i++) {
            $rawLine = $lines[$i]
            $stripped = $rawLine.Trim()
            if (-not [string]::IsNullOrEmpty($stripped) -and -not $stripped.StartsWith('#') -and $stripped.Contains('=')) {
                $eqIdx = $stripped.IndexOf('=')
                $key = $stripped.Substring(0, $eqIdx).Trim()
                if ($toRemove.Contains($key)) {
                    continue
                }
                if ($remaining.Contains($key)) {
                    $outLines.Add("$key=$($remaining[$key])")
                    $remaining.Remove($key)
                    [void]$seenUpdated.Add($key)
                    continue
                }
                if ($seenUpdated.Contains($key)) {
                    continue
                }
            }
            $outLines.Add($rawLine)
        }
    }

    foreach ($k in $remaining.Keys) {
        $outLines.Add("$k=$($remaining[$k])")
    }

    if ($outLines.Count -eq 0) {
        return ''
    }
    return ($outLines.ToArray() -join "`n") + "`n"
}

function Update-EnvFile {
    param(
        [string]$EnvPath,
        [System.Collections.Specialized.OrderedDictionary]$Updates,
        [string[]]$RemoveKeys = @(),
        [bool]$DryRun = $false
    )
    $existing = Read-TextFileUtf8 $EnvPath
    $rendered = Format-UpdatedEnv -ExistingText $existing -Updates $Updates -RemoveKeys $RemoveKeys
    if (-not $DryRun) {
        Write-TextFileUtf8NoBom -Path $EnvPath -Content $rendered
    }
    return $rendered
}

function Get-DetectedMode {
    param([hashtable]$EnvValues)
    $composeFile = $script:DefaultComposeFile
    if ($EnvValues.ContainsKey('COMPOSE_FILE') -and -not [string]::IsNullOrEmpty($EnvValues['COMPOSE_FILE'])) {
        $composeFile = $EnvValues['COMPOSE_FILE']
    }
    $parts = @()
    foreach ($p in ($composeFile.Replace(';', ':').Split(':'))) {
        $trimmed = $p.Trim()
        if (-not [string]::IsNullOrEmpty($trimmed)) {
            $parts += $trimmed
        }
    }
    if ($parts -contains $script:HostComposeFile) {
        return 'Multi-switch (host)'
    }
    if ($parts -contains $script:OverrideFilename) {
        return 'Multi-switch (bridge)'
    }
    return 'Single switch'
}

function Resolve-HostPath {
    param([string]$RawPath)
    if ([System.IO.Path]::IsPathRooted($RawPath)) {
        return [System.IO.Path]::GetFullPath($RawPath)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $script:RepoRoot $RawPath))
}

function Ensure-HostStorage {
    param(
        [hashtable]$EnvValues,
        [bool]$DryRun = $false
    )
    $dataRaw = $script:DefaultDataDir
    if ($EnvValues.ContainsKey('SWITCHLAB_DATA_DIR') -and -not [string]::IsNullOrEmpty($EnvValues['SWITCHLAB_DATA_DIR'])) {
        $dataRaw = $EnvValues['SWITCHLAB_DATA_DIR']
    } elseif (-not [string]::IsNullOrEmpty($env:SWITCHLAB_DATA_DIR)) {
        $dataRaw = $env:SWITCHLAB_DATA_DIR
    }

    $keyRaw = $script:DefaultKeyDir
    if ($EnvValues.ContainsKey('SWITCHLAB_KEY_DIR') -and -not [string]::IsNullOrEmpty($EnvValues['SWITCHLAB_KEY_DIR'])) {
        $keyRaw = $EnvValues['SWITCHLAB_KEY_DIR']
    } elseif (-not [string]::IsNullOrEmpty($env:SWITCHLAB_KEY_DIR)) {
        $keyRaw = $env:SWITCHLAB_KEY_DIR
    }

    $dataDir = Resolve-HostPath $dataRaw
    $keyDir = Resolve-HostPath $keyRaw

    if (-not $DryRun) {
        if (-not (Test-Path -LiteralPath $dataDir -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $dataDir -Force)
        }
        if (-not (Test-Path -LiteralPath $keyDir -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $keyDir -Force)
        }
    }
}

function Format-WindowsCmdArg {
    param([string]$Arg)
    if ([string]::IsNullOrEmpty($Arg)) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Arg.Length; $i++) {
        $ch = $Arg[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append(('\' * ($backslashes * 2 + 1)))
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * $backslashes))
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append(('\' * ($backslashes * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Find-Executable {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $cmd) {
        return $null
    }
    return $cmd.Source
}

function Invoke-ProcessCapture {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [string]$WorkingDirectory
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $quotedArgs = @()
    foreach ($a in $Arguments) {
        $quotedArgs += Format-WindowsCmdArg $a
    }
    $joinedArgs = $quotedArgs -join ' '

    if ($Executable -match '\.(cmd|bat)$') {
        $comspec = $env:ComSpec
        if ([string]::IsNullOrEmpty($comspec)) {
            $comspec = 'cmd.exe'
        }
        $psi.FileName = $comspec
        $exeQuoted = Format-WindowsCmdArg $Executable
        $psi.Arguments = "/d /c `"$exeQuoted $joinedArgs`""
    } else {
        $psi.FileName = $Executable
        $psi.Arguments = $joinedArgs
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $rc = $proc.ExitCode
    $proc.Dispose()

    return @{
        ExitCode = $rc
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Invoke-NativePassthrough {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [string]$WorkingDirectory,
        [AllowNull()][string]$StdInText = $null
    )
    [Console]::Out.Flush()
    [Console]::Error.Flush()

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $false
    $psi.RedirectStandardError = $false
    $psi.RedirectStandardInput = ($null -ne $StdInText)

    $quotedArgs = @()
    foreach ($a in $Arguments) {
        $quotedArgs += Format-WindowsCmdArg $a
    }
    $joinedArgs = $quotedArgs -join ' '

    if ($Executable -match '\.(cmd|bat)$') {
        $comspec = $env:ComSpec
        if ([string]::IsNullOrEmpty($comspec)) {
            $comspec = 'cmd.exe'
        }
        $psi.FileName = $comspec
        $exeQuoted = Format-WindowsCmdArg $Executable
        $psi.Arguments = "/d /c `"$exeQuoted $joinedArgs`""
    } else {
        $psi.FileName = $Executable
        $psi.Arguments = $joinedArgs
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    if ($null -ne $StdInText) {
        $proc.StandardInput.Write($StdInText)
        if (-not $StdInText.EndsWith("`n")) {
            $proc.StandardInput.Write("`n")
        }
        $proc.StandardInput.Close()
    }
    $proc.WaitForExit()
    $rc = [int]$proc.ExitCode
    $proc.Dispose()
    return $rc
}

function Invoke-Compose {
    param([string[]]$ComposeArgs)
    $dockerExe = Find-Executable 'docker'
    if ($null -eq $dockerExe) {
        Write-RuntimeError "'docker' was not found in PATH."
    }
    if ($ComposeArgs.Length -gt 0 -and $ComposeArgs[0] -eq 'up') {
        $envValues = Read-EnvFile (Join-Path $script:RepoRoot $script:EnvFilename)
        Ensure-HostStorage -EnvValues $envValues -DryRun $false
    }
    $allArgs = @('compose') + $ComposeArgs
    return Invoke-NativePassthrough -Executable $dockerExe -Arguments $allArgs -WorkingDirectory $script:RepoRoot
}

function Build-BridgeMappings {
    param(
        [string]$Bind,
        [AllowNull()][string[]]$Ips,
        [AllowNull()][Nullable[int]]$Count,
        [int]$BaseSnmpPort,
        [int]$BaseCoaPort
    )
    $mappings = New-Object 'System.Collections.Generic.List[hashtable]'
    $usedContainerUdp = New-Object 'System.Collections.Generic.HashSet[int]'
    [void]$usedContainerUdp.Add(161)
    [void]$usedContainerUdp.Add(3799)

    if ($null -ne $Ips -and $Ips.Length -gt 0) {
        $offset = 0
        $idx = 1
        foreach ($ip in $Ips) {
            if ($ip -eq $Bind) {
                $mappings.Add(@{
                    Index             = $idx
                    HostIp            = $ip
                    HostSnmpPort      = 161
                    ContainerSnmpPort = 161
                    HostCoaPort       = 3799
                    ContainerCoaPort  = 3799
                    ManagementIp      = $ip
                    UsesBaseCompose   = $true
                })
            } else {
                $cSnmp = Assert-Port ([string]($BaseSnmpPort + $offset)) 'SNMP container port'
                $cCoa = Assert-Port ([string]($BaseCoaPort + $offset)) 'CoA container port'
                if ($usedContainerUdp.Contains($cSnmp) -or $usedContainerUdp.Contains($cCoa) -or $cSnmp -eq $cCoa) {
                    Write-UsageError "Container UDP port collision ($cSnmp/$cCoa); adjust --base-snmp-port or --base-coa-port."
                }
                [void]$usedContainerUdp.Add($cSnmp)
                [void]$usedContainerUdp.Add($cCoa)
                $mappings.Add(@{
                    Index             = $idx
                    HostIp            = $ip
                    HostSnmpPort      = 161
                    ContainerSnmpPort = $cSnmp
                    HostCoaPort       = 3799
                    ContainerCoaPort  = $cCoa
                    ManagementIp      = $ip
                    UsesBaseCompose   = $false
                })
                $offset++
            }
            $idx++
        }
        return ,$mappings.ToArray()
    }

    if ($null -eq $Count -or $Count -lt 1) {
        Write-UsageError 'Switch count must be at least 1.'
    }

    $usedHostUdp = New-Object 'System.Collections.Generic.HashSet[int]'
    for ($idx = 0; $idx -lt $Count; $idx++) {
        $hostSnmp = Assert-Port ([string]($BaseSnmpPort + $idx)) 'SNMP port'
        $hostCoa = Assert-Port ([string]($BaseCoaPort + $idx)) 'CoA port'
        if ($usedHostUdp.Contains($hostSnmp) -or $usedHostUdp.Contains($hostCoa) -or $hostSnmp -eq $hostCoa) {
            Write-UsageError "Host UDP port collision ($hostSnmp/$hostCoa); adjust --base-snmp-port or --base-coa-port."
        }
        [void]$usedHostUdp.Add($hostSnmp)
        [void]$usedHostUdp.Add($hostCoa)

        if ($idx -eq 0) {
            $mappings.Add(@{
                Index             = 1
                HostIp            = $Bind
                HostSnmpPort      = $hostSnmp
                ContainerSnmpPort = 161
                HostCoaPort       = $hostCoa
                ContainerCoaPort  = 3799
                ManagementIp      = $Bind
                UsesBaseCompose   = $true
            })
        } else {
            if ($usedContainerUdp.Contains($hostSnmp) -or $usedContainerUdp.Contains($hostCoa)) {
                Write-UsageError "Container UDP port collision ($hostSnmp/$hostCoa); adjust --base-snmp-port or --base-coa-port."
            }
            [void]$usedContainerUdp.Add($hostSnmp)
            [void]$usedContainerUdp.Add($hostCoa)
            $mappings.Add(@{
                Index             = $idx + 1
                HostIp            = $Bind
                HostSnmpPort      = $hostSnmp
                ContainerSnmpPort = $hostSnmp
                HostCoaPort       = $hostCoa
                ContainerCoaPort  = $hostCoa
                ManagementIp      = $Bind
                UsesBaseCompose   = $false
            })
        }
    }
    return ,$mappings.ToArray()
}

function Format-BridgeOverrideYaml {
    param(
        [hashtable[]]$Mappings,
        [bool]$UseBindEnv
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('# Generated by switchlab setup-bridge (gitignored).')
    $lines.Add('# Re-run `./switchlab.sh setup` or `./switchlab.sh reset` to update or remove.')
    $lines.Add('services:')
    $lines.Add('  switchlab:')
    $lines.Add('    environment:')
    $lines.Add('      SWITCHLAB_SNMP_LISTEN_PORT: ""')
    $lines.Add('      SWITCHLAB_COA_LISTEN_PORT: ""')

    $portEntries = New-Object 'System.Collections.Generic.List[hashtable]'
    foreach ($m in $Mappings) {
        if ($m.UsesBaseCompose) {
            continue
        }
        $hostExpr = $m.HostIp
        if ($UseBindEnv) {
            $hostExpr = '${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}'
        }
        $portEntries.Add(@{ Target = $m.ContainerSnmpPort; Published = $m.HostSnmpPort; HostExpr = $hostExpr })
        $portEntries.Add(@{ Target = $m.ContainerCoaPort; Published = $m.HostCoaPort; HostExpr = $hostExpr })
    }

    if ($portEntries.Count -gt 0) {
        $lines.Add('    ports:')
        foreach ($entry in $portEntries) {
            $lines.Add("      - target: $($entry.Target)")
            $lines.Add("        published: `"$($entry.Published)`"")
            $lines.Add("        host_ip: `"$($entry.HostExpr)`"")
            $lines.Add('        protocol: udp')
        }
    }
    return ($lines.ToArray() -join "`n") + "`n"
}

function Format-BridgeCheatSheet {
    param(
        [hashtable[]]$Mappings,
        [string]$Bind,
        [int]$HttpPort
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add("UI: http://${Bind}:${HttpPort}")
    $lines.Add('Topology switch settings (SNMP / CoA):')
    $lines.Add(('  {0,-8} {1,-22} {2,-11} {3,-13} {4,-10} {5}' -f 'Switch', 'Host SNMP', 'Listen IP', 'Listen Port', 'CoA Port', 'Management IP'))
    foreach ($m in $Mappings) {
        $hostSnmp = "$($m.HostIp):$($m.HostSnmpPort)"
        $lines.Add(('  {0,-8} {1,-22} {2,-11} {3,-13} {4,-10} {5}' -f "sw$($m.Index)", $hostSnmp, '0.0.0.0', $m.ContainerSnmpPort, $m.ContainerCoaPort, $m.ManagementIp))
    }
    return ($lines.ToArray() -join "`n")
}

function Format-HostNetworkGuide {
    param(
        [string]$Bind,
        [int]$HttpPort,
        [AllowNull()][string]$Iface,
        [string[]]$Ips
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add("UI: http://${Bind}:${HttpPort}")
    $lines.Add('Host UDP 161 sysctl (allows non-root container user to bind UDP 161):')
    $lines.Add("  echo 'net.ipv4.ip_unprivileged_port_start=161' | sudo tee /etc/sysctl.d/99-switchlab.conf")
    $lines.Add('  sudo sysctl --system')
    if (-not [string]::IsNullOrEmpty($Iface) -and $Ips.Length -gt 0) {
        $lines.Add("Temporary secondary IPs on ${Iface}:")
        foreach ($cidr in $Ips) {
            $lines.Add("  sudo ip addr add $cidr dev $Iface")
        }
        $lines.Add('Persistent Debian snippet (/etc/network/interfaces.d/switchlab-ips):')
        foreach ($cidr in $Ips) {
            $lines.Add("  iface $Iface inet static")
            $lines.Add("      address $cidr")
        }
        $lines.Add('Topology switch settings (UDP 161 on each IP):')
        $idx = 1
        foreach ($cidr in $Ips) {
            $ipOnly = $cidr.Split('/')[0]
            $lines.Add(('  sw{0,-6} Listen: {1}:161   Management IP: {1}' -f $idx, $ipOnly))
            $idx++
        }
    }
    return ($lines.ToArray() -join "`n")
}

function Invoke-ApplyHostNetwork {
    param(
        [AllowNull()][string]$Iface,
        [string[]]$Ips
    )
    if (-not (Test-IsLinuxPlatform)) {
        Write-RuntimeError '--apply-host is only supported on Linux.'
    }
    $sudoExe = Find-Executable 'sudo'
    if ($null -eq $sudoExe) {
        Write-RuntimeError "'sudo' was not found in PATH."
    }
    $rc = Invoke-NativePassthrough -Executable $sudoExe -Arguments @('sysctl', '-w', 'net.ipv4.ip_unprivileged_port_start=161') -WorkingDirectory $script:RepoRoot
    if ($rc -ne 0) {
        return $rc
    }
    if (-not [string]::IsNullOrEmpty($Iface) -and $Ips.Length -gt 0) {
        foreach ($cidr in $Ips) {
            $rc = Invoke-NativePassthrough -Executable $sudoExe -Arguments @('ip', 'addr', 'replace', $cidr, 'dev', $Iface) -WorkingDirectory $script:RepoRoot
            if ($rc -ne 0) {
                return $rc
            }
        }
    }
    return 0
}

function Invoke-SetupSingle {
    param(
        [string]$Bind,
        [string]$HttpPortRaw,
        [string]$RestartRaw,
        [bool]$DryRun,
        [bool]$Up
    )
    $validBind = Assert-IPv4 $Bind 'bind address'
    $validPort = Assert-Port $HttpPortRaw 'HTTP port'
    $validRestart = Assert-RestartPolicy $RestartRaw

    $envPath = Join-Path $script:RepoRoot $script:EnvFilename
    $overridePath = Join-Path $script:RepoRoot $script:OverrideFilename
    $existingEnv = Read-EnvFile $envPath

    $updates = New-Object System.Collections.Specialized.OrderedDictionary
    $updates['COMPOSE_PATH_SEPARATOR'] = ':'
    $updates['COMPOSE_FILE'] = $script:DefaultComposeFile
    $updates['SWITCHLAB_BIND_ADDRESS'] = $validBind
    $updates['SWITCHLAB_HTTP_PORT'] = [string]$validPort
    $updates['SWITCHLAB_RESTART'] = $validRestart

    $renderedEnv = Update-EnvFile -EnvPath $envPath -Updates $updates -RemoveKeys @('SWITCHLAB_SNMP_PORT', 'SWITCHLAB_COA_PORT') -DryRun $DryRun

    $merged = @{}
    foreach ($k in $existingEnv.Keys) { $merged[$k] = $existingEnv[$k] }
    foreach ($k in $updates.Keys) { $merged[$k] = $updates[$k] }
    Ensure-HostStorage -EnvValues $merged -DryRun $DryRun

    if (-not $DryRun -and (Test-Path -LiteralPath $overridePath -PathType Leaf)) {
        Remove-Item -LiteralPath $overridePath -Force
    }

    if ($DryRun) {
        [Console]::Out.WriteLine('[dry-run] .env:')
        [Console]::Out.Write($renderedEnv)
        if (Test-Path -LiteralPath $overridePath -PathType Leaf) {
            [Console]::Out.WriteLine("[dry-run] Would remove $($script:OverrideFilename)")
        }
        return 0
    }

    [Console]::Out.WriteLine("Configured Single switch -> http://${validBind}:${validPort} (restart=${validRestart})")
    if ($Up) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-SetupHost {
    param(
        [string]$Bind,
        [string]$HttpPortRaw,
        [string]$RestartRaw,
        [AllowNull()][string]$Iface,
        [string[]]$Ips,
        [bool]$ApplyHost,
        [bool]$DryRun,
        [bool]$Up
    )
    $validBind = Assert-IPv4 $Bind 'bind address'
    $validPort = Assert-Port $HttpPortRaw 'HTTP port'
    $validRestart = Assert-RestartPolicy $RestartRaw
    if ($Ips.Length -gt 0 -and [string]::IsNullOrEmpty($Iface)) {
        Write-UsageError '--iface is required when --ips is specified.'
    }

    $envPath = Join-Path $script:RepoRoot $script:EnvFilename
    $overridePath = Join-Path $script:RepoRoot $script:OverrideFilename
    $existingEnv = Read-EnvFile $envPath

    $updates = New-Object System.Collections.Specialized.OrderedDictionary
    $updates['COMPOSE_PATH_SEPARATOR'] = ':'
    $updates['COMPOSE_FILE'] = $script:HostComposeFile
    $updates['SWITCHLAB_BIND_ADDRESS'] = $validBind
    $updates['SWITCHLAB_HTTP_PORT'] = [string]$validPort
    $updates['SWITCHLAB_RESTART'] = $validRestart

    $renderedEnv = Update-EnvFile -EnvPath $envPath -Updates $updates -RemoveKeys @('SWITCHLAB_SNMP_PORT', 'SWITCHLAB_COA_PORT') -DryRun $DryRun

    $merged = @{}
    foreach ($k in $existingEnv.Keys) { $merged[$k] = $existingEnv[$k] }
    foreach ($k in $updates.Keys) { $merged[$k] = $updates[$k] }
    Ensure-HostStorage -EnvValues $merged -DryRun $DryRun

    if (-not $DryRun -and (Test-Path -LiteralPath $overridePath -PathType Leaf)) {
        Remove-Item -LiteralPath $overridePath -Force
    }

    $guide = Format-HostNetworkGuide -Bind $validBind -HttpPort $validPort -Iface $Iface -Ips $Ips
    if ($DryRun) {
        [Console]::Out.WriteLine('[dry-run] .env:')
        [Console]::Out.Write($renderedEnv)
        if (Test-Path -LiteralPath $overridePath -PathType Leaf) {
            [Console]::Out.WriteLine("[dry-run] Would remove $($script:OverrideFilename)")
        }
        [Console]::Out.WriteLine($guide)
        if ($ApplyHost) {
            [Console]::Out.WriteLine('[dry-run] Would apply host sysctl/IPs via sudo.')
        }
        return 0
    }

    [Console]::Out.WriteLine("Configured Multi-switch (host) -> $($script:HostComposeFile)")
    [Console]::Out.WriteLine($guide)

    if ($ApplyHost) {
        $rc = Invoke-ApplyHostNetwork -Iface $Iface -Ips $Ips
        if ($rc -ne 0) {
            return $rc
        }
    }

    if ($Up) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-SetupBridge {
    param(
        [string]$Bind,
        [string]$HttpPortRaw,
        [string]$RestartRaw,
        [AllowNull()][string[]]$Ips,
        [AllowNull()][Nullable[int]]$Count,
        [string]$BaseSnmpRaw,
        [string]$BaseCoaRaw,
        [bool]$DryRun,
        [bool]$Up
    )
    $validBind = Assert-IPv4 $Bind 'bind address'
    $validPort = Assert-Port $HttpPortRaw 'HTTP port'
    $validRestart = Assert-RestartPolicy $RestartRaw
    $baseSnmp = Assert-Port $BaseSnmpRaw 'base SNMP port'
    $baseCoa = Assert-Port $BaseCoaRaw 'base CoA port'

    $hasIps = ($null -ne $Ips -and $Ips.Length -gt 0)
    $hasCount = ($null -ne $Count)
    if ($hasIps -and $hasCount) {
        Write-UsageError 'Specify either --ips or --count, not both.'
    }
    if (-not $hasIps -and -not $hasCount) {
        Write-UsageError 'Specify either --ips or --count.'
    }

    $mappings = Build-BridgeMappings -Bind $validBind -Ips $Ips -Count $Count -BaseSnmpPort $baseSnmp -BaseCoaPort $baseCoa
    $overrideYaml = Format-BridgeOverrideYaml -Mappings $mappings -UseBindEnv (-not $hasIps)

    $envPath = Join-Path $script:RepoRoot $script:EnvFilename
    $overridePath = Join-Path $script:RepoRoot $script:OverrideFilename
    $existingEnv = Read-EnvFile $envPath

    $envSnmpPort = [string]$baseSnmp
    $envCoaPort = [string]$baseCoa
    if ($hasIps) {
        $envSnmpPort = '161'
        $envCoaPort = '3799'
    }

    $updates = New-Object System.Collections.Specialized.OrderedDictionary
    $updates['COMPOSE_PATH_SEPARATOR'] = ':'
    $updates['COMPOSE_FILE'] = $script:BridgeComposeFile
    $updates['SWITCHLAB_BIND_ADDRESS'] = $validBind
    $updates['SWITCHLAB_HTTP_PORT'] = [string]$validPort
    $updates['SWITCHLAB_SNMP_PORT'] = $envSnmpPort
    $updates['SWITCHLAB_COA_PORT'] = $envCoaPort
    $updates['SWITCHLAB_RESTART'] = $validRestart

    $renderedEnv = Update-EnvFile -EnvPath $envPath -Updates $updates -DryRun $DryRun

    $merged = @{}
    foreach ($k in $existingEnv.Keys) { $merged[$k] = $existingEnv[$k] }
    foreach ($k in $updates.Keys) { $merged[$k] = $updates[$k] }
    Ensure-HostStorage -EnvValues $merged -DryRun $DryRun

    if (-not $DryRun) {
        Write-TextFileUtf8NoBom -Path $overridePath -Content $overrideYaml
    }

    $cheatSheet = Format-BridgeCheatSheet -Mappings $mappings -Bind $validBind -HttpPort $validPort
    if ($DryRun) {
        [Console]::Out.WriteLine('[dry-run] .env:')
        [Console]::Out.Write($renderedEnv)
        [Console]::Out.WriteLine("[dry-run] $($script:OverrideFilename):")
        [Console]::Out.Write($overrideYaml)
        [Console]::Out.WriteLine($cheatSheet)
        return 0
    }

    [Console]::Out.WriteLine("Configured Multi-switch (bridge) -> $($script:BridgeComposeFile)")
    [Console]::Out.WriteLine($cheatSheet)
    if ($Up) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-Reset {
    param([bool]$DryRun)
    $envPath = Join-Path $script:RepoRoot $script:EnvFilename
    $overridePath = Join-Path $script:RepoRoot $script:OverrideFilename
    $changed = $false

    if (Test-Path -LiteralPath $envPath -PathType Leaf) {
        $updates = New-Object System.Collections.Specialized.OrderedDictionary
        $updates['COMPOSE_PATH_SEPARATOR'] = ':'
        $updates['COMPOSE_FILE'] = $script:DefaultComposeFile
        $rendered = Update-EnvFile -EnvPath $envPath -Updates $updates -RemoveKeys @('SWITCHLAB_SNMP_PORT', 'SWITCHLAB_COA_PORT') -DryRun $DryRun
        $changed = $true
        if ($DryRun) {
            [Console]::Out.WriteLine('[dry-run] .env:')
            [Console]::Out.Write($rendered)
        }
    }

    if (Test-Path -LiteralPath $overridePath -PathType Leaf) {
        $changed = $true
        if ($DryRun) {
            [Console]::Out.WriteLine("[dry-run] Would remove $($script:OverrideFilename)")
        } else {
            Remove-Item -LiteralPath $overridePath -Force
        }
    }

    if (-not $DryRun) {
        if ($changed) {
            [Console]::Out.WriteLine('Reset to default single-switch profile (compose.yaml).')
        } else {
            [Console]::Out.WriteLine('Already using default single-switch profile.')
        }
    }
    return 0
}

function Get-DefaultDbPath {
    $envValues = Read-EnvFile (Join-Path $script:RepoRoot $script:EnvFilename)
    $dataRaw = $script:DefaultDataDir
    if ($envValues.ContainsKey('SWITCHLAB_DATA_DIR') -and -not [string]::IsNullOrEmpty($envValues['SWITCHLAB_DATA_DIR'])) {
        $dataRaw = $envValues['SWITCHLAB_DATA_DIR']
    } elseif (-not [string]::IsNullOrEmpty($env:SWITCHLAB_DATA_DIR)) {
        $dataRaw = $env:SWITCHLAB_DATA_DIR
    }
    return Join-Path (Resolve-HostPath $dataRaw) 'switch.db'
}

function Compare-NormalizedPaths {
    param(
        [string]$First,
        [string]$Second
    )
    $a = [System.IO.Path]::GetFullPath($First).TrimEnd('\', '/')
    $b = [System.IO.Path]::GetFullPath($Second).TrimEnd('\', '/')
    if (Test-IsLinuxPlatform) {
        return [string]::Equals($a, $b, [System.StringComparison]::Ordinal)
    }
    return [string]::Equals($a, $b, [System.StringComparison]::OrdinalIgnoreCase)
}

function Invoke-ResetPassword {
    param(
        [AllowNull()][string]$DbOverride,
        [bool]$DryRun
    )
    $defaultDb = Get-DefaultDbPath
    $target = $defaultDb
    if (-not [string]::IsNullOrEmpty($DbOverride)) {
        $target = Resolve-HostPath $DbOverride
    }

    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        Write-RuntimeError "Switch Lab database not found at $target."
    }

    if ($DryRun) {
        [Console]::Out.WriteLine("[dry-run] Would clear kv['admin_hash'] in $target (keeping all switch configuration).")
        return 0
    }

    $dockerExe = Find-Executable 'docker'
    if ($null -eq $dockerExe) {
        Write-RuntimeError "'docker' was not found in PATH."
    }

    $useDefaultMount = [string]::IsNullOrEmpty($DbOverride) -or (Compare-NormalizedPaths $target $defaultDb)
    if ($useDefaultMount) {
        $psRes = Invoke-ProcessCapture -Executable $dockerExe -Arguments @('compose', 'ps', '--status', 'running', '-q', 'switchlab') -WorkingDirectory $script:RepoRoot
        $runningId = $psRes.StdOut.Trim()
        if ($psRes.ExitCode -eq 0 -and -not [string]::IsNullOrEmpty($runningId)) {
            return Invoke-NativePassthrough -Executable $dockerExe -Arguments @('compose', 'exec', '-T', 'switchlab', 'python', '-', '/data/switch.db', $target) -WorkingDirectory $script:RepoRoot -StdInText $script:ResetPasswordPy
        }
        return Invoke-NativePassthrough -Executable $dockerExe -Arguments @('compose', 'run', '--rm', '-T', '--no-deps', '--entrypoint', 'python', 'switchlab', '-', '/data/switch.db', $target) -WorkingDirectory $script:RepoRoot -StdInText $script:ResetPasswordPy
    }

    $dbDir = [System.IO.Path]::GetDirectoryName($target)
    $dbBase = [System.IO.Path]::GetFileName($target)
    return Invoke-NativePassthrough -Executable $dockerExe -Arguments @('compose', 'run', '--rm', '-T', '--no-deps', '-v', "${dbDir}:/reset-db", '--entrypoint', 'python', 'switchlab', '-', "/reset-db/$dbBase", $target) -WorkingDirectory $script:RepoRoot -StdInText $script:ResetPasswordPy
}

function Invoke-Update {
    param([bool]$Force)
    if (-not (Test-Path -LiteralPath $script:RepoRoot -PathType Container)) {
        Write-RuntimeError "repository directory not found: $($script:RepoRoot)."
    }

    $gitExe = Find-Executable 'git'
    if ($null -eq $gitExe) {
        Write-RuntimeError "'git' was not found in PATH. Install Git to use update."
    }

    $topRes = Invoke-ProcessCapture -Executable $gitExe -Arguments @('rev-parse', '--show-toplevel') -WorkingDirectory $script:RepoRoot
    $toplevel = $topRes.StdOut.Trim()
    if ($topRes.ExitCode -ne 0 -or [string]::IsNullOrEmpty($toplevel)) {
        $detail = $topRes.StdErr.Trim()
        $suffix = ''
        if (-not [string]::IsNullOrEmpty($detail)) {
            $suffix = " ($detail)"
        }
        Write-RuntimeError "$($script:RepoRoot) is not a Git repository${suffix}."
    }

    if (-not (Compare-NormalizedPaths $toplevel $script:RepoRoot)) {
        Write-RuntimeError "$($script:RepoRoot) is not the root of a Git checkout (found $toplevel)."
    }

    $statusRes = Invoke-ProcessCapture -Executable $gitExe -Arguments @('status', '--porcelain', '--untracked-files=no') -WorkingDirectory $script:RepoRoot
    if ($statusRes.ExitCode -ne 0) {
        $detail = $statusRes.StdErr.Trim()
        $suffix = ''
        if (-not [string]::IsNullOrEmpty($detail)) {
            $suffix = ": $detail"
        }
        Write-RuntimeError "could not check Git working tree status${suffix}."
    }

    $dirtyLines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($ln in ($statusRes.StdOut -split "`r?`n")) {
        if (-not [string]::IsNullOrWhiteSpace($ln)) {
            $dirtyLines.Add($ln)
        }
    }
    if ($dirtyLines.Count -gt 0) {
        [Console]::Error.WriteLine('Error: tracked files have uncommitted local modifications; refusing to update:')
        foreach ($ln in $dirtyLines) {
            [Console]::Error.WriteLine("  $ln")
        }
        [Console]::Error.WriteLine('Commit, stash (`git stash`), or discard your local changes and retry.')
        return 1
    }

    $beforeRes = Invoke-ProcessCapture -Executable $gitExe -Arguments @('rev-parse', 'HEAD') -WorkingDirectory $script:RepoRoot
    $before = ''
    if ($beforeRes.ExitCode -eq 0) {
        $before = $beforeRes.StdOut.Trim()
    }

    [Console]::Out.WriteLine('Pulling latest changes (git pull --ff-only)...')
    $pullRc = Invoke-NativePassthrough -Executable $gitExe -Arguments @('pull', '--ff-only') -WorkingDirectory $script:RepoRoot
    if ($pullRc -ne 0) {
        [Console]::Error.WriteLine("Error: 'git pull --ff-only' failed (exit code $pullRc). Check your branch's upstream tracking, network access, or reconcile diverged local commits manually.")
        return $pullRc
    }

    $afterRes = Invoke-ProcessCapture -Executable $gitExe -Arguments @('rev-parse', 'HEAD') -WorkingDirectory $script:RepoRoot
    $after = ''
    if ($afterRes.ExitCode -eq 0) {
        $after = $afterRes.StdOut.Trim()
    }

    if (-not $Force -and -not [string]::IsNullOrEmpty($before) -and -not [string]::IsNullOrEmpty($after) -and $before -eq $after) {
        $shortSha = $after
        if ($shortSha.Length -gt 7) {
            $shortSha = $shortSha.Substring(0, 7)
        }
        [Console]::Out.WriteLine("Already up to date ($shortSha); skipping rebuild.")
        return 0
    }

    [Console]::Out.WriteLine('Rebuilding and restarting Switch Lab...')
    $freshScript = Join-Path $script:RepoRoot 'switchlab.ps1'
    $psExe = (Get-Process -Id $PID).Path
    $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $freshScript, 'rebuild')
    if (Test-IsLinuxPlatform) {
        $psArgs = @('-NoProfile', '-File', $freshScript, 'rebuild')
    }
    return Invoke-NativePassthrough -Executable $psExe -Arguments $psArgs -WorkingDirectory $script:RepoRoot
}

function Read-PromptLine {
    param(
        [string]$Prompt,
        [string]$Default = ''
    )
    $suffix = ''
    if (-not [string]::IsNullOrEmpty($Default)) {
        $suffix = " [$Default]"
    }
    [Console]::Out.Write("${Prompt}${suffix}: ")
    $raw = [Console]::In.ReadLine()
    if ($null -eq $raw) {
        [Console]::Out.WriteLine()
        exit 0
    }
    $trimmed = $raw.Trim()
    if ([string]::IsNullOrEmpty($trimmed)) {
        return $Default
    }
    return $trimmed
}

function Read-PromptYesNo {
    param(
        [string]$Prompt,
        [bool]$Default
    )
    $hint = 'y/N'
    if ($Default) {
        $hint = 'Y/n'
    }
    [Console]::Out.Write("${Prompt} [${hint}]: ")
    $raw = [Console]::In.ReadLine()
    if ($null -eq $raw) {
        [Console]::Out.WriteLine()
        exit 0
    }
    $trimmed = $raw.Trim().ToLowerInvariant()
    if ([string]::IsNullOrEmpty($trimmed)) {
        return $Default
    }
    return ($trimmed -eq 'y' -or $trimmed -eq 'yes')
}

function Read-CommonPrompts {
    $existing = Read-EnvFile (Join-Path $script:RepoRoot $script:EnvFilename)
    $defaultBind = ''
    if ($existing.ContainsKey('SWITCHLAB_BIND_ADDRESS') -and -not [string]::IsNullOrEmpty($existing['SWITCHLAB_BIND_ADDRESS'])) {
        $defaultBind = $existing['SWITCHLAB_BIND_ADDRESS']
    } else {
        $defaultBind = Get-LocalIPv4
    }
    $defaultPort = '8000'
    if ($existing.ContainsKey('SWITCHLAB_HTTP_PORT') -and -not [string]::IsNullOrEmpty($existing['SWITCHLAB_HTTP_PORT'])) {
        $defaultPort = $existing['SWITCHLAB_HTTP_PORT']
    }
    $defaultRestart = 'no'
    if ($existing.ContainsKey('SWITCHLAB_RESTART') -and -not [string]::IsNullOrEmpty($existing['SWITCHLAB_RESTART'])) {
        $defaultRestart = $existing['SWITCHLAB_RESTART']
    }

    $bind = Assert-IPv4 (Read-PromptLine 'UI bind address' $defaultBind) 'bind address'
    $httpPort = Assert-Port (Read-PromptLine 'HTTP port' $defaultPort) 'HTTP port'
    $restart = Assert-RestartPolicy (Read-PromptLine 'Restart policy (no / unless-stopped)' $defaultRestart)
    return @{
        Bind     = $bind
        HttpPort = [string]$httpPort
        Restart  = $restart
    }
}

function Invoke-InteractiveSetupSingle {
    $common = Read-CommonPrompts
    $rc = Invoke-SetupSingle -Bind $common.Bind -HttpPortRaw $common.HttpPort -RestartRaw $common.Restart -DryRun $false -Up $false
    if ($rc -ne 0) {
        return $rc
    }
    if (Read-PromptYesNo 'Start now?' $true) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-InteractiveSetupHost {
    $common = Read-CommonPrompts
    $iface = Read-PromptLine 'Secondary NIC (optional, e.g. ens192)' ''
    $ips = @()
    if (-not [string]::IsNullOrEmpty($iface)) {
        $rawIps = Read-PromptLine 'Switch IPs with prefix (comma-separated, e.g. 192.0.2.11/24,192.0.2.12/24)' ''
        if (-not [string]::IsNullOrEmpty($rawIps)) {
            $ips = ConvertFrom-HostIps $rawIps
        }
    }
    $applyHost = Read-PromptYesNo 'Apply host sysctl/IPs now via sudo?' $false
    $rc = Invoke-SetupHost -Bind $common.Bind -HttpPortRaw $common.HttpPort -RestartRaw $common.Restart -Iface $iface -Ips $ips -ApplyHost $applyHost -DryRun $false -Up $false
    if ($rc -ne 0) {
        return $rc
    }
    if (Read-PromptYesNo 'Start now?' $true) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-InteractiveSetupBridge {
    $common = Read-CommonPrompts
    $spec = Read-PromptLine 'Switch IPs (comma-separated) or switch count' '3'
    $ips = $null
    $count = $null
    if ($spec -match '^\d+$') {
        $stripped = $spec.TrimStart('0')
        if ([string]::IsNullOrEmpty($stripped)) {
            $count = 0
        } elseif ($stripped.Length -gt 5) {
            Write-UsageError "Invalid switch count: '$spec'"
        } else {
            $count = [int]$stripped
        }
    } else {
        $ips = ConvertFrom-BridgeIps $spec
    }
    $rc = Invoke-SetupBridge -Bind $common.Bind -HttpPortRaw $common.HttpPort -RestartRaw $common.Restart -Ips $ips -Count $count -BaseSnmpRaw '1161' -BaseCoaRaw '13799' -DryRun $false -Up $false
    if ($rc -ne 0) {
        return $rc
    }
    if (Read-PromptYesNo 'Start now?' $true) {
        return Invoke-Compose @('up', '--build', '-d')
    }
    return 0
}

function Invoke-InteractiveSetup {
    [Console]::Out.WriteLine('Mode:')
    [Console]::Out.WriteLine('  1) Single switch')
    [Console]::Out.WriteLine('  2) Multi-switch host network (Linux)')
    [Console]::Out.WriteLine('  3) Multi-switch bridge')
    $choice = Read-PromptLine 'Choice' '1'
    if ($choice -eq '1') {
        return Invoke-InteractiveSetupSingle
    }
    if ($choice -eq '2') {
        return Invoke-InteractiveSetupHost
    }
    if ($choice -eq '3') {
        return Invoke-InteractiveSetupBridge
    }
    Write-UsageError "Unknown mode choice: '$choice'"
}

function Invoke-InteractiveMenu {
    $envPath = Join-Path $script:RepoRoot $script:EnvFilename
    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        [Console]::Out.WriteLine('Switch Lab (not configured)')
        [Console]::Out.WriteLine('  1) Setup')
        [Console]::Out.WriteLine('  2) Start')
        [Console]::Out.WriteLine('  3) Update')
        [Console]::Out.WriteLine('  0) Quit')
        $choice = Read-PromptLine 'Choice' '1'
        if ($choice -eq '1') { return Invoke-InteractiveSetup }
        if ($choice -eq '2') { return Invoke-Compose @('up', '--build', '-d') }
        if ($choice -eq '3') { return Invoke-Update -Force $false }
        if ($choice -eq '0' -or $choice -eq 'q' -or $choice -eq 'quit') { return 0 }
        Write-UsageError "Unknown choice: '$choice'"
    }

    $envValues = Read-EnvFile $envPath
    $mode = Get-DetectedMode $envValues
    $bind = '127.0.0.1'
    if ($envValues.ContainsKey('SWITCHLAB_BIND_ADDRESS') -and -not [string]::IsNullOrEmpty($envValues['SWITCHLAB_BIND_ADDRESS'])) {
        $bind = $envValues['SWITCHLAB_BIND_ADDRESS']
    }
    $httpPort = '8000'
    if ($envValues.ContainsKey('SWITCHLAB_HTTP_PORT') -and -not [string]::IsNullOrEmpty($envValues['SWITCHLAB_HTTP_PORT'])) {
        $httpPort = $envValues['SWITCHLAB_HTTP_PORT']
    }

    [Console]::Out.WriteLine("Switch Lab $($script:EmDash) $mode (http://${bind}:${httpPort})")
    [Console]::Out.WriteLine('  1) Start')
    [Console]::Out.WriteLine('  2) Rebuild')
    [Console]::Out.WriteLine('  3) Update')
    [Console]::Out.WriteLine('  4) Stop')
    [Console]::Out.WriteLine('  5) Logs')
    [Console]::Out.WriteLine('  6) Status')
    [Console]::Out.WriteLine('  7) Setup')
    [Console]::Out.WriteLine('  8) Reset config')
    [Console]::Out.WriteLine('  9) Reset password')
    [Console]::Out.WriteLine('  0) Quit')
    $choice = Read-PromptLine 'Choice' '1'
    switch ($choice) {
        '1' { return Invoke-Compose @('up', '-d') }
        '2' { return Invoke-Compose @('up', '--build', '-d') }
        '3' { return Invoke-Update -Force $false }
        '4' { return Invoke-Compose @('stop') }
        '5' { return Invoke-Compose @('logs', '-f') }
        '6' { return Invoke-Compose @('ps') }
        '7' { return Invoke-InteractiveSetup }
        '8' { return Invoke-Reset -DryRun $false }
        '9' {
            if (-not (Read-PromptYesNo 'Reset administrator password? (Switch configuration is kept)' $false)) {
                return 0
            }
            return Invoke-ResetPassword -DbOverride $null -DryRun $false
        }
        '0' { return 0 }
        'q' { return 0 }
        'quit' { return 0 }
        default { Write-UsageError "Unknown choice: '$choice'" }
    }
}

function Write-Help {
    [Console]::Out.WriteLine(@'
usage: switchlab [-h] [command] [options]

Switch Lab Docker launcher (run with no arguments for interactive menu).

commands:
  setup           Guided interactive setup
  setup-single    Configure single-switch mode (compose.yaml)
  setup-host      Configure Linux host-network multi-switch mode
  setup-bridge    Configure Docker bridge multi-switch mode
  up              Start Switch Lab (docker compose up -d)
  rebuild         Rebuild and start (docker compose up --build -d)
  update          Pull latest changes and rebuild if updated (git pull --ff-only)
  down            Stop and remove containers (docker compose down)
  stop            Stop containers (docker compose stop)
  restart         Restart containers (docker compose restart)
  status          Show container status (docker compose ps)
  logs            Show container logs (docker compose logs)
  reset           Reset .env to default single-switch compose.yaml
  reset-password  Clear administrator password hash in switch.db without wiping switch configuration

Run `.\switchlab.ps1 <command> --help` for command-specific options.
'@)
}

function Write-SubcommandHelp {
    param([string]$Command)
    switch ($Command) {
        'setup' { [Console]::Out.WriteLine("usage: switchlab setup`n`nGuided interactive setup.") }
        'setup-single' { [Console]::Out.WriteLine("usage: switchlab setup-single [--bind IP] [--http-port PORT] [--restart no|unless-stopped] [--dry-run] [--up]`n`nConfigure single-switch mode (compose.yaml).") }
        'setup-host' { [Console]::Out.WriteLine("usage: switchlab setup-host [--bind IP] [--http-port PORT] [--restart no|unless-stopped] [--iface NAME] [--ips CIDR,...] [--apply-host] [--dry-run] [--up]`n`nConfigure Linux host-network multi-switch mode (compose.host.yaml).") }
        'setup-bridge' { [Console]::Out.WriteLine("usage: switchlab setup-bridge [--bind IP] [--http-port PORT] [--restart no|unless-stopped] (--ips IP,... | --count N) [--base-snmp-port PORT] [--base-coa-port PORT] [--dry-run] [--up]`n`nConfigure Docker bridge multi-switch mode (compose.yaml:compose.multi.override.yaml).") }
        'up' { [Console]::Out.WriteLine("usage: switchlab up [--build]`n`nStart Switch Lab (docker compose up -d).") }
        'rebuild' { [Console]::Out.WriteLine("usage: switchlab rebuild`n`nRebuild and start (docker compose up --build -d).") }
        'update' { [Console]::Out.WriteLine("usage: switchlab update [--force|-Force]`n`nPull latest changes and rebuild if updated (git pull --ff-only).") }
        'down' { [Console]::Out.WriteLine("usage: switchlab down`n`nStop and remove containers (docker compose down).") }
        'stop' { [Console]::Out.WriteLine("usage: switchlab stop`n`nStop containers (docker compose stop).") }
        'restart' { [Console]::Out.WriteLine("usage: switchlab restart`n`nRestart containers (docker compose restart).") }
        'status' { [Console]::Out.WriteLine("usage: switchlab status`n`nShow container status (docker compose ps).") }
        'logs' { [Console]::Out.WriteLine("usage: switchlab logs [-f|--follow] [--tail N]`n`nShow container logs (docker compose logs).") }
        'reset' { [Console]::Out.WriteLine("usage: switchlab reset [--dry-run]`n`nReset .env to default single-switch compose.yaml.") }
        'reset-password' { [Console]::Out.WriteLine("usage: switchlab reset-password [--db PATH] [--dry-run]`n`nClear administrator password hash in switch.db via the Switch Lab container.") }
    }
}

function Convert-RawArgs {
    param([object[]]$InputArgs)
    $flat = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $InputArgs) {
        if ($null -eq $item) {
            continue
        }
        if ($item -is [System.Array]) {
            # Unquoted comma-separated values in PowerShell arrive as an array (e.g. 192.0.2.10,192.0.2.11).
            $flat.Add(($item -join ','))
        } else {
            $flat.Add([string]$item)
        }
    }
    return ,$flat.ToArray()
}

function Get-OptionValue {
    param(
        [string[]]$Tokens,
        [ref]$IndexRef,
        [string]$OptName
    )
    $nextIdx = $IndexRef.Value + 1
    if ($nextIdx -ge $Tokens.Length) {
        Write-UsageError "Option $OptName requires a value."
    }
    $IndexRef.Value = $nextIdx
    return $Tokens[$nextIdx]
}

function Split-OptionToken {
    param([string]$Token)
    $eqIdx = $Token.IndexOf('=')
    if ($eqIdx -gt 0 -and $Token.StartsWith('-')) {
        return @{
            Name     = $Token.Substring(0, $eqIdx)
            HasValue = $true
            Value    = $Token.Substring($eqIdx + 1)
        }
    }
    return @{
        Name     = $Token
        HasValue = $false
        Value    = $null
    }
}

function Invoke-Main {
    param([object[]]$RawInput)
    $tokens = Convert-RawArgs $RawInput
    $isInteractive = Test-IsInteractiveInput

    if ($tokens.Length -eq 0) {
        if ($isInteractive) {
            return Invoke-InteractiveMenu
        }
        Write-Help
        return 0
    }

    $cmd = $tokens[0]
    $rest = @()
    if ($tokens.Length -gt 1) {
        $rest = $tokens[1..($tokens.Length - 1)]
    }

    switch ($cmd) {
        { $_ -in @('-h', '--help', '-Help', '-?', 'help') } {
            Write-Help
            return 0
        }
        'setup' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) {
                    Write-SubcommandHelp 'setup'
                    return 0
                }
                Write-UsageError "Unknown option for setup: '$($rest[0])'"
            }
            return Invoke-InteractiveSetup
        }
        'setup-single' {
            if ($rest.Length -eq 0 -and $isInteractive) {
                return Invoke-InteractiveSetupSingle
            }
            $bind = '127.0.0.1'
            $httpPort = '8000'
            $restart = 'no'
            $dryRun = $false
            $up = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                $sp = Split-OptionToken $rest[$i]
                switch ($sp.Name) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'setup-single'; return 0 }
                    { $_ -in @('--bind', '-Bind') } {
                        if ($sp.HasValue) { $bind = $sp.Value } else { $bind = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--http-port', '-HttpPort') } {
                        if ($sp.HasValue) { $httpPort = $sp.Value } else { $httpPort = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--restart', '-Restart') } {
                        if ($sp.HasValue) { $restart = $sp.Value } else { $restart = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--dry-run', '-DryRun') } { $dryRun = $true }
                    { $_ -in @('--up', '-Up') } { $up = $true }
                    default { Write-UsageError "Unknown option for setup-single: '$($rest[$i])'" }
                }
            }
            return Invoke-SetupSingle -Bind $bind -HttpPortRaw $httpPort -RestartRaw $restart -DryRun $dryRun -Up $up
        }
        'setup-host' {
            if ($rest.Length -eq 0 -and $isInteractive) {
                return Invoke-InteractiveSetupHost
            }
            $bind = $null
            $httpPort = '8000'
            $restart = 'no'
            $iface = $null
            $ipsRaw = $null
            $applyHost = $false
            $dryRun = $false
            $up = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                $sp = Split-OptionToken $rest[$i]
                switch ($sp.Name) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'setup-host'; return 0 }
                    { $_ -in @('--bind', '-Bind') } {
                        if ($sp.HasValue) { $bind = $sp.Value } else { $bind = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--http-port', '-HttpPort') } {
                        if ($sp.HasValue) { $httpPort = $sp.Value } else { $httpPort = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--restart', '-Restart') } {
                        if ($sp.HasValue) { $restart = $sp.Value } else { $restart = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--iface', '-Iface') } {
                        if ($sp.HasValue) { $iface = $sp.Value } else { $iface = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--ips', '-Ips') } {
                        if ($sp.HasValue) { $ipsRaw = $sp.Value } else { $ipsRaw = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--apply-host', '-ApplyHost') } { $applyHost = $true }
                    { $_ -in @('--dry-run', '-DryRun') } { $dryRun = $true }
                    { $_ -in @('--up', '-Up') } { $up = $true }
                    default { Write-UsageError "Unknown option for setup-host: '$($rest[$i])'" }
                }
            }
            if ([string]::IsNullOrEmpty($bind)) {
                $bind = Get-LocalIPv4
            }
            $ips = @()
            if (-not [string]::IsNullOrEmpty($ipsRaw)) {
                $ips = ConvertFrom-HostIps $ipsRaw
            }
            return Invoke-SetupHost -Bind $bind -HttpPortRaw $httpPort -RestartRaw $restart -Iface $iface -Ips $ips -ApplyHost $applyHost -DryRun $dryRun -Up $up
        }
        'setup-bridge' {
            if ($rest.Length -eq 0 -and $isInteractive) {
                return Invoke-InteractiveSetupBridge
            }
            $bind = '127.0.0.1'
            $httpPort = '8000'
            $restart = 'no'
            $ipsRaw = $null
            $hasIps = $false
            $countRaw = $null
            $hasCount = $false
            $baseSnmp = '1161'
            $baseCoa = '13799'
            $dryRun = $false
            $up = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                $sp = Split-OptionToken $rest[$i]
                switch ($sp.Name) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'setup-bridge'; return 0 }
                    { $_ -in @('--bind', '-Bind') } {
                        if ($sp.HasValue) { $bind = $sp.Value } else { $bind = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--http-port', '-HttpPort') } {
                        if ($sp.HasValue) { $httpPort = $sp.Value } else { $httpPort = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--restart', '-Restart') } {
                        if ($sp.HasValue) { $restart = $sp.Value } else { $restart = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--ips', '-Ips') } {
                        $hasIps = $true
                        if ($sp.HasValue) { $ipsRaw = $sp.Value } else { $ipsRaw = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--count', '-Count') } {
                        $hasCount = $true
                        if ($sp.HasValue) { $countRaw = $sp.Value } else { $countRaw = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--base-snmp-port', '-BaseSnmpPort') } {
                        if ($sp.HasValue) { $baseSnmp = $sp.Value } else { $baseSnmp = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--base-coa-port', '-BaseCoaPort') } {
                        if ($sp.HasValue) { $baseCoa = $sp.Value } else { $baseCoa = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--dry-run', '-DryRun') } { $dryRun = $true }
                    { $_ -in @('--up', '-Up') } { $up = $true }
                    default { Write-UsageError "Unknown option for setup-bridge: '$($rest[$i])'" }
                }
            }
            $ips = $null
            if ($hasIps) {
                $ips = ConvertFrom-BridgeIps ([string]$ipsRaw)
            }
            $countVal = $null
            if ($hasCount) {
                $ctText = ([string]$countRaw).Trim()
                if ($ctText -notmatch '^\d+$') {
                    Write-UsageError "Invalid switch count: '$countRaw'"
                }
                $stripped = $ctText.TrimStart('0')
                if ([string]::IsNullOrEmpty($stripped)) {
                    $countVal = 0
                } elseif ($stripped.Length -gt 5) {
                    Write-UsageError "Invalid switch count: '$countRaw'"
                } else {
                    $countVal = [int]$stripped
                }
            }
            return Invoke-SetupBridge -Bind $bind -HttpPortRaw $httpPort -RestartRaw $restart -Ips $ips -Count $countVal -BaseSnmpRaw $baseSnmp -BaseCoaRaw $baseCoa -DryRun $dryRun -Up $up
        }
        'up' {
            $build = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                switch ($rest[$i]) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'up'; return 0 }
                    { $_ -in @('--build', '-Build') } { $build = $true }
                    default { Write-UsageError "Unknown option for up: '$($rest[$i])'" }
                }
            }
            if ($build) {
                return Invoke-Compose @('up', '--build', '-d')
            }
            return Invoke-Compose @('up', '-d')
        }
        'rebuild' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) { Write-SubcommandHelp 'rebuild'; return 0 }
                Write-UsageError "Unknown option for rebuild: '$($rest[0])'"
            }
            return Invoke-Compose @('up', '--build', '-d')
        }
        'update' {
            $force = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                switch ($rest[$i]) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'update'; return 0 }
                    { $_ -in @('--force', '-Force') } { $force = $true }
                    default { Write-UsageError "Unknown option for update: '$($rest[$i])'" }
                }
            }
            return Invoke-Update -Force $force
        }
        'down' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) { Write-SubcommandHelp 'down'; return 0 }
                Write-UsageError "Unknown option for down: '$($rest[0])'"
            }
            return Invoke-Compose @('down')
        }
        'stop' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) { Write-SubcommandHelp 'stop'; return 0 }
                Write-UsageError "Unknown option for stop: '$($rest[0])'"
            }
            return Invoke-Compose @('stop')
        }
        'restart' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) { Write-SubcommandHelp 'restart'; return 0 }
                Write-UsageError "Unknown option for restart: '$($rest[0])'"
            }
            return Invoke-Compose @('restart')
        }
        'status' {
            if ($rest.Length -gt 0) {
                if ($rest[0] -in @('-h', '--help', '-Help', '-?')) { Write-SubcommandHelp 'status'; return 0 }
                Write-UsageError "Unknown option for status: '$($rest[0])'"
            }
            return Invoke-Compose @('ps')
        }
        'logs' {
            $logArgs = New-Object 'System.Collections.Generic.List[string]'
            $logArgs.Add('logs')
            for ($i = 0; $i -lt $rest.Length; $i++) {
                $sp = Split-OptionToken $rest[$i]
                switch ($sp.Name) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'logs'; return 0 }
                    { $_ -in @('-f', '--follow', '-Follow') } { $logArgs.Add('-f') }
                    { $_ -in @('--tail', '-Tail') } {
                        $val = $null
                        if ($sp.HasValue) { $val = $sp.Value } else { $val = Get-OptionValue $rest ([ref]$i) $sp.Name }
                        $logArgs.Add('--tail')
                        $logArgs.Add($val)
                    }
                    default { Write-UsageError "Unknown option for logs: '$($rest[$i])'" }
                }
            }
            return Invoke-Compose $logArgs.ToArray()
        }
        'reset' {
            $dryRun = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                switch ($rest[$i]) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'reset'; return 0 }
                    { $_ -in @('--dry-run', '-DryRun') } { $dryRun = $true }
                    default { Write-UsageError "Unknown option for reset: '$($rest[$i])'" }
                }
            }
            return Invoke-Reset -DryRun $dryRun
        }
        'reset-password' {
            $dbOverride = $null
            $dryRun = $false
            for ($i = 0; $i -lt $rest.Length; $i++) {
                $sp = Split-OptionToken $rest[$i]
                switch ($sp.Name) {
                    { $_ -in @('-h', '--help', '-Help', '-?') } { Write-SubcommandHelp 'reset-password'; return 0 }
                    { $_ -in @('--db', '-Db') } {
                        if ($sp.HasValue) { $dbOverride = $sp.Value } else { $dbOverride = Get-OptionValue $rest ([ref]$i) $sp.Name }
                    }
                    { $_ -in @('--dry-run', '-DryRun') } { $dryRun = $true }
                    default { Write-UsageError "Unknown option for reset-password: '$($rest[$i])'" }
                }
            }
            return Invoke-ResetPassword -DbOverride $dbOverride -DryRun $dryRun
        }
        default {
            Write-UsageError "Unknown command: '$cmd'. Run '.\switchlab.ps1 --help' for usage."
        }
    }
}

$exitCode = Invoke-Main -RawInput $args
exit $exitCode
