<#
.SYNOPSIS
  Bootstrap launcher for Antigravity-Gemini-Guard on Windows x64.
  Resolves bundled PSF-signed Embedded Python first, falls back to existing Python 3.9+,
  or downloads verified Python 3.12.10 Embedded x64 from python.org (via local proxy or direct).
#>
param(
    [ValidateSet('install', 'uninstall', 'status')]
    [string]$Action = 'install',
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$StateRoot = Join-Path $env:LOCALAPPDATA 'AntigravityGeminiGuard'
$BundledPy = Join-Path $RepoRoot 'runtime-python\python.exe'
$InstalledPy = Join-Path $StateRoot 'python\python.exe'

$PyVersion = '3.12.10'
$PyUrl = "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-embed-amd64.zip"
$PySha256 = '4ACBED6DD1C744B0376E3B1CF57CE906F9DC9E95E68824584C8099A63025A3C3'

function Test-IsReparsePoint([string]$LiteralPath) {
    if (-not $LiteralPath -or -not (Test-Path -LiteralPath $LiteralPath)) {
        return $false
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Assert-NotReparsePoint([string]$LiteralPath) {
    if (Test-IsReparsePoint $LiteralPath) {
        throw "检测到软链接或重解析点（Junction），已拒绝操作路径：$LiteralPath"
    }
}

function Assert-NoNestedReparsePoints([string]$DirPath) {
    if (-not $DirPath -or -not (Test-Path -LiteralPath $DirPath)) {
        return
    }
    Assert-NotReparsePoint $DirPath
    foreach ($child in @(Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction SilentlyContinue)) {
        if ([bool]($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "检测到嵌套软链接或重解析点（Junction），已拒绝操作路径：$($child.FullName)"
        }
        if ($child.PSIsContainer) {
            Assert-NoNestedReparsePoints $child.FullName
        }
    }
}

function Remove-DirectoryTreeSafe([string]$LiteralPath, [bool]$BestEffort = $false) {
    if (-not $LiteralPath -or -not (Test-Path -LiteralPath $LiteralPath)) {
        return
    }
    Assert-NotReparsePoint $LiteralPath
    try {
        foreach ($child in @(Get-ChildItem -LiteralPath $LiteralPath -Force -ErrorAction Stop)) {
            $childPath = $child.FullName
            if ([bool]($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                if ($child.PSIsContainer) {
                    [System.IO.Directory]::Delete($childPath, $false)
                } else {
                    [System.IO.File]::Delete($childPath)
                }
                if (Test-Path -LiteralPath $childPath) {
                    throw "无法安全移除嵌套重解析点：$childPath"
                }
            } elseif ($child.PSIsContainer) {
                Remove-DirectoryTreeSafe -LiteralPath $childPath -BestEffort $BestEffort
            } else {
                if ([bool]($child.Attributes -band [System.IO.FileAttributes]::ReadOnly)) {
                    $child.Attributes = ($child.Attributes -bxor [System.IO.FileAttributes]::ReadOnly)
                }
                [System.IO.File]::Delete($childPath)
            }
        }
        [System.IO.Directory]::Delete($LiteralPath, $false)
    } catch {
        if (-not $BestEffort) {
            throw
        }
    }
}

function Test-HostArch {
    $arch = $null
    try {
        $regEnv = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'PROCESSOR_ARCHITECTURE' -ErrorAction SilentlyContinue
        if ($regEnv -and $regEnv.PROCESSOR_ARCHITECTURE) {
            $arch = [string]$regEnv.PROCESSOR_ARCHITECTURE
        }
    } catch { }
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    $archLow = ($arch + '').ToLowerInvariant()
    if ($archLow -eq 'arm64') {
        Write-Host '[错误] 当前设备为 Windows ARM64 架构。' -ForegroundColor Red
        Write-Host '底层 ProxyBridge 依赖的 WinDivert64.sys 内核驱动目前仅官方支持 Windows x64（AMD64），暂不支持 ARM64。' -ForegroundColor Yellow
        exit 1
    }
    if ($archLow -ne 'amd64') {
        Write-Host "[错误] 仅支持 64 位 Windows 10/11 (x64)，当前架构：$arch" -ForegroundColor Red
        exit 1
    }
}

function Find-SystemPython {
    foreach ($candidate in @('python.exe', 'python3.exe')) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $exe = $cmd.Source
        if ($exe -like '*\WindowsApps\*') { continue }
        if (Test-IsReparsePoint $exe) { continue }
        try {
            $ver = & $exe -c "import sys; print(1 if sys.version_info >= (3, 9) else 0)" 2>$null
            if ($ver -and $ver.Trim() -eq '1') { return $exe }
        } catch { }
    }
    $pyLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        try {
            $resolved = & $pyLauncher.Source -3 -c "import sys; print(sys.executable if sys.version_info >= (3, 9) else '')" 2>$null
            if ($resolved -and (Test-Path -LiteralPath $resolved.Trim()) -and -not (Test-IsReparsePoint $resolved.Trim())) {
                return $resolved.Trim()
            }
        } catch { }
    }
    return $null
}

function ConvertTo-LoopbackProxyCandidate([string]$RawSpec, [string]$DefaultScheme = 'http') {
    if (-not $RawSpec) { return $null }
    $text = $RawSpec.Trim()
    if (-not $text -or $text.StartsWith('#')) { return $null }
    if ($text -match '^\d{1,5}$') {
        $p = [int]$text
        if ($p -ge 1 -and $p -le 65535) {
            return @{ Url = "${DefaultScheme}://127.0.0.1:$p"; Auth = $null }
        }
        return $null
    }
    $withScheme = if ($text -match '^[A-Za-z][A-Za-z0-9+.-]*://') { $text } else { "${DefaultScheme}://$text" }
    $uri = $null
    if (-not [System.Uri]::TryCreate($withScheme, [System.UriKind]::Absolute, [ref]$uri)) {
        return $null
    }
    $schemeLow = $uri.Scheme.ToLowerInvariant()
    $curlScheme = switch ($schemeLow) {
        'http' { 'http' }
        'https' { 'http' }
        'socks' { 'socks5h' }
        'socks5' { 'socks5h' }
        'socks5h' { 'socks5h' }
        default { $null }
    }
    if (-not $curlScheme) { return $null }
    $hostLow = $uri.Host.ToLowerInvariant()
    if ($hostLow -notin @('127.0.0.1', 'localhost', '::1', '[::1]')) { return $null }
    if ($uri.Port -lt 1 -or $uri.Port -gt 65535) { return $null }

    $urlHost = if ($hostLow -eq '::1') { '[::1]' } elseif ($hostLow -eq 'localhost') { '127.0.0.1' } else { $hostLow }
    $authVal = $null
    if ($uri.UserInfo) {
        $parts = $uri.UserInfo -split ':', 2
        $user = [System.Uri]::UnescapeDataString($parts[0])
        $pass = if ($parts.Count -gt 1) { [System.Uri]::UnescapeDataString($parts[1]) } else { '' }
        if ($user) {
            $authVal = "${user}:${pass}"
        }
    }
    return @{ Url = "${curlScheme}://${urlHost}:$($uri.Port)"; Auth = $authVal }
}

function Test-LocalPortOpen([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(120, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-LocalProxyCandidates {
    $candidates = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    function Add-Candidate($cand) {
        if (-not $cand) { return }
        $key = "$($cand.Url)|$($null -ne $cand.Auth)"
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $candidates.Add($cand)
        }
    }

    $proxyTxt = Join-Path $StateRoot 'proxy.txt'
    if ((Test-Path -LiteralPath $proxyTxt) -and -not (Test-IsReparsePoint $proxyTxt)) {
        foreach ($line in (Get-Content -LiteralPath $proxyTxt -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            Add-Candidate (ConvertTo-LoopbackProxyCandidate $line 'http')
        }
    }

    $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    try {
        $reg = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        if ($reg -and [int]($reg.ProxyEnable) -eq 1 -and $reg.ProxyServer) {
            $rawSrv = [string]$reg.ProxyServer
            foreach ($chunk in ($rawSrv -split ';')) {
                $part = $chunk.Trim()
                if (-not $part) { continue }
                if ($part.Contains('=')) {
                    $kv = $part -split '=', 2
                    $k = $kv[0].Trim().ToLowerInvariant()
                    $v = $kv[1].Trim()
                    if ($k -in @('http', 'https')) {
                        Add-Candidate (ConvertTo-LoopbackProxyCandidate $v 'http')
                    } elseif ($k -in @('socks', 'socks5')) {
                        Add-Candidate (ConvertTo-LoopbackProxyCandidate $v 'socks5h')
                    }
                } else {
                    Add-Candidate (ConvertTo-LoopbackProxyCandidate $part 'http')
                }
            }
        }
    } catch { }

    foreach ($port in @(7897, 7890, 7891, 10808, 10809, 1080, 1087, 2080, 20171)) {
        if (Test-LocalPortOpen $port) {
            Add-Candidate @{ Url = "http://127.0.0.1:$port"; Auth = $null }
            Add-Candidate @{ Url = "socks5h://127.0.0.1:$port"; Auth = $null }
        }
    }
    return $candidates
}

function Invoke-VerifiedPythonDownload([string]$Url, [string]$OutFile, [string]$ExpectedSha256) {
    $curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
    if ((Test-Path -LiteralPath $curlExe) -and -not (Test-IsReparsePoint $curlExe)) {
        foreach ($cand in (Get-LocalProxyCandidates)) {
            if (Test-Path -LiteralPath $OutFile) {
                Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            }
            try {
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $curlExe
                $argParts = @(
                    '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--max-redirs', '5',
                    '--connect-timeout', '8', '--max-time', '90',
                    '--proxy', ('"' + $cand.Url + '"')
                )
                if ($cand.Auth) { $argParts += @('-K', '-') }
                $argParts += @('-o', ('"' + $OutFile + '"'), '-w', '"%{url_effective}"', ('"' + $Url + '"'))
                $psi.Arguments = ($argParts -join ' ')
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.RedirectStandardInput = [bool]$cand.Auth
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true

                $proc = [System.Diagnostics.Process]::Start($psi)
                if ($cand.Auth) {
                    $escaped = ([string]$cand.Auth).Replace('\', '\\').Replace('"', '\"')
                    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                    $cfgBytes = $utf8NoBom.GetBytes("proxy-user = `"$escaped`"`n")
                    $baseIn = $proc.StandardInput.BaseStream
                    $baseIn.Write($cfgBytes, 0, $cfgBytes.Length)
                    $baseIn.Flush()
                    $baseIn.Close()
                }
                $effUrl = $proc.StandardOutput.ReadToEnd().Trim()
                $null = $proc.StandardError.ReadToEnd()
                if (-not $proc.WaitForExit(95000)) {
                    try { $proc.Kill() } catch { }
                    continue
                }
                if ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $OutFile)) {
                    if ($effUrl) {
                        $effUri = [System.Uri]$effUrl
                        if ($effUri.Scheme.ToLowerInvariant() -ne 'https' -or $effUri.Host.ToLowerInvariant() -ne 'www.python.org') {
                            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
                            continue
                        }
                    }
                    $hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToUpperInvariant()
                    if ($hash -eq $ExpectedSha256) {
                        return
                    }
                    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
                }
            } catch {
                if (Test-Path -LiteralPath $OutFile) {
                    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
    $actual = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $ExpectedSha256) {
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        throw "官方 Python 压缩包 SHA256 校验失败（期望 $ExpectedSha256，实际 $actual）"
    }
}

function Install-EmbeddedPythonTo([string]$DestinationDir) {
    Assert-NotReparsePoint $DestinationDir
    Write-Host "未检测到系统 Python 3.9+，正在从 python.org 下载官方签名便携版 Python $PyVersion (~11 MB)..." -ForegroundColor Cyan
    $parentDir = Split-Path -Parent $DestinationDir
    Assert-NotReparsePoint $parentDir
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    $tmpZip = Join-Path $env:TEMP "python-$PyVersion-embed-amd64-$PID.zip"
    $stageDir = Join-Path $parentDir ".staging-python-dl-$PID"
    Assert-NotReparsePoint $tmpZip
    Assert-NotReparsePoint $stageDir
    try {
        Invoke-VerifiedPythonDownload -Url $PyUrl -OutFile $tmpZip -ExpectedSha256 $PySha256
        if (Test-Path -LiteralPath $stageDir) {
            Remove-DirectoryTreeSafe -LiteralPath $stageDir
        }
        Expand-Archive -LiteralPath $tmpZip -DestinationPath $stageDir -Force
        Assert-NoNestedReparsePoints $stageDir
        if (Test-Path -LiteralPath $DestinationDir) {
            Remove-DirectoryTreeSafe -LiteralPath $DestinationDir
        }
        Move-Item -LiteralPath $stageDir -Destination $DestinationDir
        return (Join-Path $DestinationDir 'python.exe')
    } finally {
        if ((Test-Path -LiteralPath $tmpZip) -and -not (Test-IsReparsePoint $tmpZip)) {
            Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
        }
        if ((Test-Path -LiteralPath $stageDir) -and -not (Test-IsReparsePoint $stageDir)) {
            Remove-DirectoryTreeSafe -LiteralPath $stageDir -BestEffort $true
        }
    }
}

function Ensure-EmbeddedPython {
    Assert-NotReparsePoint $StateRoot
    Assert-NotReparsePoint (Join-Path $StateRoot 'python')
    if ((Test-Path -LiteralPath $BundledPy) -and -not (Test-IsReparsePoint $BundledPy)) { return $BundledPy }
    if ((Test-Path -LiteralPath $InstalledPy) -and -not (Test-IsReparsePoint $InstalledPy)) { return $InstalledPy }

    $sysPy = Find-SystemPython
    if ($sysPy) { return $sysPy }

    return (Install-EmbeddedPythonTo -DestinationDir (Join-Path $StateRoot 'python'))
}

Test-HostArch
Assert-NotReparsePoint $StateRoot
Assert-NotReparsePoint (Join-Path $StateRoot 'guard')
Assert-NotReparsePoint (Join-Path $StateRoot 'python')

if ($Action -eq 'uninstall') {
    $RemoveStateRequested = ($ExtraArgs -contains '--remove-state')
    $TempPyDir = $null
    $TempGuardDir = $null
    try {
        $PythonExe = $null
        if ((Test-Path -LiteralPath $BundledPy) -and -not (Test-IsReparsePoint $BundledPy)) {
            $PythonExe = $BundledPy
        } else {
            $PythonExe = Find-SystemPython
        }
        if (-not $PythonExe) {
            if ((Test-Path -LiteralPath $InstalledPy) -and -not (Test-IsReparsePoint $InstalledPy)) {
                if ($RemoveStateRequested) {
                    $SrcPyDir = Join-Path $StateRoot 'python'
                    Assert-NoNestedReparsePoints $SrcPyDir
                    $TempPyDir = Join-Path $env:TEMP "agg-uninst-py-$PID"
                    if (Test-Path -LiteralPath $TempPyDir) {
                        Remove-DirectoryTreeSafe -LiteralPath $TempPyDir
                    }
                    Copy-Item -LiteralPath $SrcPyDir -Destination $TempPyDir -Recurse -Force
                    $PythonExe = Join-Path $TempPyDir 'python.exe'
                } else {
                    $PythonExe = $InstalledPy
                }
            } else {
                $TempPyDir = Join-Path $env:TEMP "agg-uninst-py-$PID"
                $PythonExe = Install-EmbeddedPythonTo -DestinationDir $TempPyDir
            }
        }

        $InstallerScript = Join-Path $RepoRoot 'windows\win_installer.py'
        if (-not (Test-Path -LiteralPath $InstallerScript)) {
            $StateInstaller = Join-Path $StateRoot 'guard\windows\win_installer.py'
            $SrcGuardDir = Join-Path $StateRoot 'guard'
            if ($RemoveStateRequested -and (Test-Path -LiteralPath $SrcGuardDir)) {
                Assert-NoNestedReparsePoints $SrcGuardDir
                $TempGuardDir = Join-Path $env:TEMP "agg-uninst-src-$PID"
                if (Test-Path -LiteralPath $TempGuardDir) {
                    Remove-DirectoryTreeSafe -LiteralPath $TempGuardDir
                }
                Copy-Item -LiteralPath $SrcGuardDir -Destination $TempGuardDir -Recurse -Force
                $InstallerScript = Join-Path $TempGuardDir 'windows\win_installer.py'
            } else {
                $InstallerScript = $StateInstaller
            }
        }

        Set-Location -LiteralPath $env:TEMP
        & $PythonExe -B $InstallerScript uninstall @ExtraArgs
        exit $LASTEXITCODE
    } finally {
        if ($TempPyDir -and (Test-Path -LiteralPath $TempPyDir) -and -not (Test-IsReparsePoint $TempPyDir)) {
            Remove-DirectoryTreeSafe -LiteralPath $TempPyDir -BestEffort $true
        }
        if ($TempGuardDir -and (Test-Path -LiteralPath $TempGuardDir) -and -not (Test-IsReparsePoint $TempGuardDir)) {
            Remove-DirectoryTreeSafe -LiteralPath $TempGuardDir -BestEffort $true
        }
    }
}

$PythonExe = Ensure-EmbeddedPython

if ($Action -eq 'status') {
    $GuardScript = Join-Path $StateRoot 'guard\guard\win_guard.py'
    if (-not (Test-Path -LiteralPath $GuardScript)) {
        $GuardScript = Join-Path $RepoRoot 'guard\win_guard.py'
    }
    & $PythonExe -B $GuardScript status @ExtraArgs
    exit $LASTEXITCODE
}

$InstallerScript = Join-Path $RepoRoot 'windows\win_installer.py'
if (-not (Test-Path -LiteralPath $InstallerScript)) {
    $InstallerScript = Join-Path $StateRoot 'guard\windows\win_installer.py'
}
& $PythonExe -B $InstallerScript $Action @ExtraArgs
exit $LASTEXITCODE
