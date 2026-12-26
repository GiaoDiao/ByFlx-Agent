#Requires -RunAsAdministrator
<#
.SYNOPSIS
  ByFlx Agent — Official Hardened Windows Installer & Upgrader (byflx.com · §6.4 / §8.5)
.DESCRIPTION
  Run the console installation command to perform a fresh native install. An
  existing data directory is replaced after the new package is verified, so
  the new ticket creates a new node identity.
#>
param(
  [string]$Server = $(if ($env:SERVER_URL) { $env:SERVER_URL } else { "wss://edge.byflx.com/ws/agent" }),
  [string]$Ticket = "",
  [string]$Port = "",
  [switch]$NonInteractive,
  [string]$ReleaseBase = "",
  [string]$TlsCert = $(if ($env:TLS_CERT_FILE) { $env:TLS_CERT_FILE } else { "" }),
  [string]$TlsKey = $(if ($env:TLS_KEY_FILE) { $env:TLS_KEY_FILE } else { "" }),
  [string]$Repo = $(if ($env:BYFLX_GITHUB_REPO) { $env:BYFLX_GITHUB_REPO } else { "__BYFLX_GITHUB_REPO__" }),
  [string]$Version = $(if ($env:BYFLX_VERSION) { $env:BYFLX_VERSION } else { "latest" }),
  [string]$Mirror = $(if ($env:GITHUB_MIRROR) { $env:GITHUB_MIRROR } else { "" }),
  [string]$ReleasePubKey = $(if ($env:BYFLX_RELEASE_PUBKEY_HEX) { $env:BYFLX_RELEASE_PUBKEY_HEX } else { "__BYFLX_RELEASE_PUBKEY_HEX__" }),
  [string]$ReleasePubKey2 = $(if ($env:BYFLX_RELEASE_PUBKEY_2_HEX) { $env:BYFLX_RELEASE_PUBKEY_2_HEX } else { "__BYFLX_RELEASE_PUBKEY_2_HEX__" }),
  [string]$InstallDir = "$env:ProgramData\ByFlx\bin",
  [string]$DataDir = $(if ($env:DATA_DIR) { $env:DATA_DIR } else { "$env:ProgramData\ByFlx\data" }),
  [switch]$Dev,
  [switch]$AllowRemoteUpgrade,
  [switch]$NoRemoteUpgrade,
  [switch]$Upgrade,
  [switch]$Uninstall,
  [switch]$Purge
)

$ErrorActionPreference = "Stop"
if ($AllowRemoteUpgrade -and $NoRemoteUpgrade) { throw '请只指定一个自动升级选项。' }
if ($Upgrade -and ($AllowRemoteUpgrade -or $NoRemoteUpgrade)) { throw '升级保留本机自动升级授权，请勿同时指定授权参数。' }
# Ensure TLS 1.2+ on Windows PowerShell 5.1 (.NET Framework 4.8 defaults to older TLS on Win10/Server 2016-2019)
try {
  $tlsProto = [Net.SecurityProtocolType]::Tls12
  if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
    $tlsProto = $tlsProto -bor [Net.SecurityProtocolType]::Tls13
  }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor $tlsProto
} catch {}

if ($Repo -eq ('__BYFLX_GITHUB_' + 'REPO__') -or [string]::IsNullOrWhiteSpace($Repo)) {
  $Repo = "GiaoDiao/ByFlx-Agent"
}
if ($ReleasePubKey -eq ('__BYFLX_RELEASE_' + 'PUBKEY_HEX__')) {
  $ReleasePubKey = ""
}
if ($ReleasePubKey2 -eq ('__BYFLX_RELEASE_' + 'PUBKEY_2_HEX__')) {
  $ReleasePubKey2 = ""
}
$TaskName = "ByFlxAgent"
$LegacyServiceName = "ByFlxAgent"
$FwRuleName = "ByFlx Agent Inbound TCP"

function Write-Info($msg) { Write-Host "[ByFlx] $msg" -ForegroundColor Cyan }
function Write-Warn($msg) { Write-Host "[ByFlx 提示] $msg" -ForegroundColor Yellow }

# Strict parameter validation to prevent ScheduledTask argument injection and unsafe -Purge paths (AGENT-09, AGENT-10)
function Assert-SafeParam([string]$Name, [string]$Value, [switch]$AllowSpaces) {
  if ([string]::IsNullOrEmpty($Value)) { return }
  if ($Value -match '[\x00-\x1F\x7F"`''$;|&<>]') {
    throw "-$Name 包含不安全字符。"
  }
  if (-not $AllowSpaces -and $Value -match '\s') {
    throw "-$Name 不允许空白字符。"
  }
  if ($Value -match '\.\.') {
    throw "-$Name 不允许上级路径。"
  }
}

function Assert-SafePurgePath([string]$PathToCheck, [string]$Label) {
  $full = [System.IO.Path]::GetFullPath($PathToCheck).TrimEnd('\', '/')
  $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
  if ([string]::IsNullOrWhiteSpace($full) -or $full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "禁止删除驱动器根目录： ${Label}: $full"
  }
  $protected = @(
    $env:SystemRoot,
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)},
    $env:ProgramData,
    $env:SystemDrive,
    "$env:SystemDrive\Users"
  ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
    [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/')
  }
  foreach ($p in $protected) {
    if ($full.Equals($p, [System.StringComparison]::OrdinalIgnoreCase)) {
      throw "禁止删除受保护的系统目录： ${Label}: $full"
    }
  }
  $leaf = Split-Path $full -Leaf
  if ($leaf -notmatch '(?i)(byflx|fluxnet|bytetide)') {
    throw "禁止删除非 ByFlx 目录： ${Label}: $full"
  }
  return $full
}

function Get-NormalizedTaskPath([string]$PathValue) {
  if ([string]::IsNullOrWhiteSpace($PathValue)) { return "" }
  $FullPath = [System.IO.Path]::GetFullPath($PathValue)
  $Trimmed = $FullPath.TrimEnd('\', '/')
  if ($Trimmed -match '^[A-Za-z]:$') { return "$Trimmed\" }
  return $Trimmed
}

# Reuse only the data path from our task on a normal reinstall. Never evaluate
# the task's command line or reuse its server URL, ticket, TLS paths or policy.
if (-not ($Upgrade -or $Uninstall -or $Purge)) {
  $ExistingTask = Get-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction SilentlyContinue
  foreach ($ExistingAction in $ExistingTask.Actions) {
    if ($ExistingAction.Execute -ne (Join-Path $InstallDir 'byflx-agent.exe')) { continue }
    $PreviousArgs = $ExistingAction.Arguments
    if (!$PSBoundParameters.ContainsKey('DataDir') -and !$env:DATA_DIR -and $PreviousArgs -match '(?:^|\s)-data-dir\s+"([^"]+)"') {
      $PreviousData = Get-NormalizedTaskPath $Matches[1]
      if ($PreviousData -ne $ExistingAction.WorkingDirectory -or $PreviousData -eq [IO.Path]::GetPathRoot($PreviousData)) {
        throw '原有数据目录异常，请指定 -DataDir。'
      }
      $DataDir = $PreviousData
    }
  }
}

Assert-SafeParam -Name "ReleaseBase" -Value $ReleaseBase
if ($ReleaseBase -and $ReleaseBase -notmatch '^https://' -and !($Dev -and $ReleaseBase -match '^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]+)?/')) { throw '下载地址必须使用 HTTPS。' }
Assert-SafeParam -Name "Server" -Value $Server
Assert-SafeParam -Name "Repo" -Value $Repo
Assert-SafeParam -Name "Version" -Value $Version
Assert-SafeParam -Name "Mirror" -Value $Mirror
Assert-SafeParam -Name "ReleasePubKey" -Value $ReleasePubKey
Assert-SafeParam -Name "ReleasePubKey2" -Value $ReleasePubKey2
Assert-SafeParam -Name "InstallDir" -Value $InstallDir -AllowSpaces
Assert-SafeParam -Name "DataDir" -Value $DataDir -AllowSpaces
Assert-SafeParam -Name "TlsCert" -Value $TlsCert -AllowSpaces
Assert-SafeParam -Name "TlsKey" -Value $TlsKey -AllowSpaces

if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
  throw "仓库格式应为 owner/repo。"
}
if ($Version -notmatch '^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?)$') {
  throw "无效版本： $Version"
}
if (-not [string]::IsNullOrWhiteSpace($Mirror) -and ($Mirror -notmatch '^https://')) {
  throw "镜像地址必须使用 HTTPS。"
}
if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey) -and ($ReleasePubKey -notmatch '^[0-9a-fA-F]{64}$')) {
  throw "发布公钥应为 64 位十六进制 Ed25519 公钥。"
}
if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey2) -and ($ReleasePubKey2 -notmatch '^[0-9a-fA-F]{64}$')) {
  throw "备用公钥应为 64 位十六进制 Ed25519 公钥。"
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
function ConvertTo-QuotedTaskPath([string]$PathValue) {
  # Double trailing backslashes for a quoted drive root (e.g. "C:\\").
  return '"' + ($PathValue -replace '(\\+)$', '$1$1') + '"'
}

$DataDir = Get-NormalizedTaskPath $DataDir
$TlsCert = Get-NormalizedTaskPath $TlsCert
$TlsKey = Get-NormalizedTaskPath $TlsKey
$BinPath = Join-Path $InstallDir "byflx-agent.exe"

function Stop-ByFlxAgent {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  }
  if (Get-Service -Name $LegacyServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $LegacyServiceName -Force -ErrorAction SilentlyContinue
  }
  Get-Process -Name "byflx-agent" -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path -eq $BinPath } catch { $false }
  } | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 300
}

if ($Uninstall -or $Purge) {
  Stop-ByFlxAgent
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  }
  if (Get-Service -Name $LegacyServiceName -ErrorAction SilentlyContinue) {
    sc.exe delete $LegacyServiceName | Out-Null
  }
  Remove-NetFirewallRule -DisplayName $FwRuleName -ErrorAction SilentlyContinue
  Remove-Item -Force $BinPath -ErrorAction SilentlyContinue
  if ($Purge) {
    $parentDir = Split-Path $InstallDir -Parent
    $safeParent = Assert-SafePurgePath -PathToCheck $parentDir -Label "InstallDir parent"
    $safeData = Assert-SafePurgePath -PathToCheck $DataDir -Label "DataDir"
    Remove-Item -Recurse -Force $safeParent -ErrorAction SilentlyContinue
    if (-not $safeData.StartsWith($safeParent, [System.StringComparison]::OrdinalIgnoreCase)) {
      Remove-Item -Recurse -Force $safeData -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "INSTALL_MODE" -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "GOMEMLIMIT" -ErrorAction SilentlyContinue
    Write-Info "已删除程序、配置和节点数据。"
  } else {
    Write-Info "已卸载程序，保留 $DataDir 中的节点数据。"
  }
  exit 0
}

if (-not $Upgrade -and [string]::IsNullOrWhiteSpace($Server)) {
  throw "请指定主站地址 -Server。"
}
if (-not $Upgrade) {
  $ServerUri = $null
  if (-not [Uri]::TryCreate($Server, [UriKind]::Absolute, [ref]$ServerUri) -or
      [string]::IsNullOrWhiteSpace($ServerUri.Host) -or $ServerUri.UserInfo -or $ServerUri.Fragment -or
      ($ServerUri.Scheme -ne "wss" -and -not ($Dev -and $ServerUri.Scheme -eq "ws" -and $ServerUri.IsLoopback))) {
    throw "主站地址应使用 wss://，本机开发可指定 -Dev。"
  }
} else {
  $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  foreach ($ExistingAction in $ExistingTask.Actions) {
    if ($ExistingAction.Arguments -match '(?:^|\s)-server\s+"?ws://' -and
        $ExistingAction.Arguments -notmatch '(?:^|\s)-dev(?:=true)?(?:\s|$)') {
      throw "原计划任务使用明文地址，请使用 wss:// 或指定 -Dev 进行本机开发。"
    }
  }
}
if (-not $Upgrade) {
  if ([string]::IsNullOrWhiteSpace($Ticket) -or $Ticket -cnotmatch '^[A-Za-z0-9]{7}\z') {
    throw '全新覆盖安装需要新的 7 位安装票据，请从控制台复制完整安装命令。'
  }
  if (Test-Path -LiteralPath $DataDir) {
    $ExistingData = Get-Item -LiteralPath $DataDir -Force
    if ($ExistingData.PSIsContainer -eq $false -or ($ExistingData.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw '数据目录必须是普通目录，不能是符号链接。'
    }
    Write-Info '检测到已有安装；确认后将全新覆盖并删除旧节点身份、端口、配额和流量记录。'
  }
}

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

# Restrict the data directory before writing the account installation ticket.
# Locale-independent well-known SIDs: *S-1-5-19 = LocalService, *S-1-5-32-544 = Administrators, *S-1-5-18 = SYSTEM
icacls $DataDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "设置数据目录权限失败。"
}

$BaseUrl = if ($ReleaseBase) {
  $ReleaseBase.TrimEnd('/')
} elseif ($Version -eq "latest") {
  "https://github.com/$Repo/releases/latest/download"
} else {
  "https://github.com/$Repo/releases/download/$Version"
}
if (-not [string]::IsNullOrWhiteSpace($Mirror)) {
  $BaseUrl = "$($Mirror.TrimEnd('/'))/$BaseUrl"
}

# PROCESSOR_ARCHITEW6432 gives the host architecture when using a 32-bit shell.
$HostArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$Platform = switch ($HostArch) {
  'AMD64' { 'windows-amd64' }
  'ARM64' { 'windows-arm64' }
  default { throw "不支持的系统架构：$HostArch。请使用 64 位 Windows。" }
}
$Asset = "byflx-agent-$Platform.zip"
function Get-UpgradeConsent {
  if ($AllowRemoteUpgrade) { return 'true' }
  if ($NoRemoteUpgrade -or $NonInteractive -or ![Environment]::UserInteractive -or [Console]::IsInputRedirected) { return 'false' }
  do {
    $answer = Read-Host '是否允许主站下发自动升级任务？允许后可在用户控制台升级，服务可能重启。[y/N]'
    if ($answer -in 'y','yes','是') { return 'true' }
    if ([string]::IsNullOrWhiteSpace($answer) -or $answer -in 'n','no','否') { return 'false' }
    Write-Warn '请输入 y 或 n，直接回车默认不允许。'
  } while ($true)
}

function Get-NativePorts([string]$Binary, [string]$Mode) {
  $wizardArgs = @('-network-setup', $Mode, '-server', $Server, '-data-dir', $DataDir)
  if ($Dev) { $wizardArgs += '-dev' }
  if ($Port -and $Mode -eq 'install') { $wizardArgs += "-port=$Port" }
  if ($env:SSH_CONNECTION -match '\s(\d{1,5})$') { $wizardArgs += "-ssh-port=$($Matches[1])" }
  if (!$NonInteractive -and [Environment]::UserInteractive -and ![Console]::IsInputRedirected) {
    $wizardArgs += '-interactive'
  }
  $result = & $Binary @wizardArgs
  if ($LASTEXITCODE -ne 0 -or !$result) { throw '端口配置未完成，未应用更改。' }
  $settings = $result | ConvertFrom-Json
  if ($null -eq $settings.listen_port -or $null -eq $settings.advertise_port) { throw '端口配置无效。' }
  return $result
}

function Set-NativePorts([string]$Config) {
  $pending = Join-Path $DataDir ('.network-' + [Guid]::NewGuid().ToString('N'))
  try {
    [IO.File]::WriteAllText($pending, $Config, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $pending -Destination $NetworkFile -Force
  } finally {
    Remove-Item -LiteralPath $pending -ErrorAction SilentlyContinue
  }
}

$NetworkFile = Join-Path $DataDir 'network.json'
$Started = $false
$Replacing = $false
$Registered = $false
$PreviousTask = $null
$Backups = @{}
$DataWasReset = $false
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("byflx-" + [System.Guid]::NewGuid().ToString("N"))
$OldDataBackup = Join-Path $TmpDir "old-data"
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Asset
  $SumsPath = Join-Path $TmpDir "SHA256SUMS"
  $ManifestPath = Join-Path $TmpDir "manifest.json"
  $SigPath = Join-Path $TmpDir "manifest.json.sig"

  Write-Info "正在下载 $Asset（$Repo · $Version）…"
  function Get-InstallFile([string]$Name, [string]$Destination) {
    $downloadUrl = "$BaseUrl/$Name"
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
      # Prefer IPv4 for release downloads without changing host networking.
      # If IPv4 is unavailable, fall back to the default address family.
      Write-Info "优先使用 IPv4 下载（仅本次请求，不修改宿主机网络）…"
      & $curl.Source -4 -fL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o $Destination $downloadUrl
      if ($LASTEXITCODE -eq 0) { return }
      Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
      Write-Info "IPv4 下载失败，尝试默认网络出口（可能是 IPv6）…"
      & $curl.Source -fL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 60 -o $Destination $downloadUrl
      if ($LASTEXITCODE -eq 0) { return }
      Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
    }
    $lastError = $null
    for ($attempt=1; $attempt -le 3; $attempt++) {
      try {
        Invoke-WebRequest -UseBasicParsing -Uri $downloadUrl -OutFile $Destination -TimeoutSec 45
        return
      } catch {
        $lastError = $_
        if ($attempt -eq 3) { break }
        Start-Sleep -Seconds $attempt
      }
    }
    if ($lastError) { throw "下载 $Name 失败，请检查网络和发布版本。" }
    throw "下载 $Name 失败，请检查网络和发布版本。"
  }
  Get-InstallFile $Asset $ZipPath
  if ($ReleasePubKey -or $ReleasePubKey2) {
    Get-InstallFile 'manifest.json' $ManifestPath
    Get-InstallFile 'manifest.json.sig' $SigPath
  } else {
    Get-InstallFile 'SHA256SUMS' $SumsPath
  }

function Test-Ed25519SignatureNative([byte[]]$PubKeyBytes, [byte[]]$MessageBytes, [byte[]]$SigBytes) {
  if (-not ("ByFlx.Ed25519Verifier" -as [type])) {
    $ed25519Cs = @"
using System;
using System.Numerics;
using System.Security.Cryptography;

namespace ByFlx {
  public static class Ed25519Verifier {
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D = Mod(-121665 * ModInv(121666));
    private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) >> 2, P);
    private static readonly ExtPoint BasePoint = MakeBasePoint();

    private struct ExtPoint {
      public BigInteger X, Y, Z, T;
    }

    private static BigInteger Mod(BigInteger x) {
      BigInteger r = x % P;
      return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger ModL(BigInteger x) {
      BigInteger r = x % L;
      return r.Sign < 0 ? r + L : r;
    }

    private static BigInteger ModInv(BigInteger x) {
      return BigInteger.ModPow(Mod(x), P - 2, P);
    }

    private static BigInteger FromLEUnsigned(byte[] buf, int offset, int count) {
      byte[] tmp = new byte[count + 1];
      Buffer.BlockCopy(buf, offset, tmp, 0, count);
      return new BigInteger(tmp);
    }

    private static ExtPoint MakeBasePoint() {
      BigInteger by = Mod(4 * ModInv(5));
      BigInteger bx;
      if (!RecoverX(by, 0, out bx)) throw new InvalidOperationException("base point init failed");
      return new ExtPoint { X = bx, Y = by, Z = BigInteger.One, T = Mod(bx * by) };
    }

    private static bool RecoverX(BigInteger y, int signBit, out BigInteger x) {
      x = BigInteger.Zero;
      if (y >= P) return false;
      BigInteger y2 = Mod(y * y);
      BigInteger u = Mod(y2 - 1);
      BigInteger v = Mod(D * y2 + 1);
      BigInteger uv = Mod(u * ModInv(v));
      BigInteger cand = BigInteger.ModPow(uv, (P + 3) >> 3, P);
      BigInteger check = Mod(v * cand * cand);
      if (check != u) {
        if (check != Mod(-u)) return false;
        cand = Mod(cand * I);
        if (Mod(v * cand * cand) != u) return false;
      }
      if (cand.IsZero && signBit == 1) return false;
      int parity = cand.IsEven ? 0 : 1;
      if (parity != signBit) cand = P - cand;
      x = cand;
      return true;
    }

    private static bool DecodePoint(byte[] enc, int offset, out ExtPoint pt) {
      pt = default(ExtPoint);
      byte[] copy = new byte[32];
      Buffer.BlockCopy(enc, offset, copy, 0, 32);
      int signBit = (copy[31] & 0x80) >> 7;
      copy[31] &= 0x7F;
      BigInteger y = FromLEUnsigned(copy, 0, 32);
      BigInteger x;
      if (!RecoverX(y, signBit, out x)) return false;
      pt = new ExtPoint { X = x, Y = y, Z = BigInteger.One, T = Mod(x * y) };
      return true;
    }

    private static ExtPoint Add(ExtPoint p1, ExtPoint p2) {
      BigInteger a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
      BigInteger b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
      BigInteger c = Mod(2 * D * p1.T * p2.T);
      BigInteger d2 = Mod(2 * p1.Z * p2.Z);
      BigInteger e = Mod(b - a);
      BigInteger f = Mod(d2 - c);
      BigInteger g = Mod(d2 + c);
      BigInteger h = Mod(b + a);
      return new ExtPoint {
        X = Mod(e * f),
        Y = Mod(g * h),
        T = Mod(e * h),
        Z = Mod(f * g)
      };
    }

    private static ExtPoint ScalarMult(ExtPoint pt, BigInteger k) {
      ExtPoint acc = new ExtPoint { X = BigInteger.Zero, Y = BigInteger.One, Z = BigInteger.One, T = BigInteger.Zero };
      ExtPoint cur = pt;
      while (k.Sign > 0) {
        if (!k.IsEven) acc = Add(acc, cur);
        cur = Add(cur, cur);
        k >>= 1;
      }
      return acc;
    }

    private static bool PointsEqual(ExtPoint p1, ExtPoint p2) {
      return Mod(p1.X * p2.Z - p2.X * p1.Z).IsZero && Mod(p1.Y * p2.Z - p2.Y * p1.Z).IsZero;
    }

    public static bool Verify(byte[] pubKey, byte[] message, byte[] signature) {
      if (pubKey == null || pubKey.Length != 32 || signature == null || signature.Length != 64 || message == null) {
        return false;
      }
      ExtPoint A, R;
      if (!DecodePoint(pubKey, 0, out A)) return false;
      if (!DecodePoint(signature, 0, out R)) return false;
      BigInteger S = FromLEUnsigned(signature, 32, 32);
      if (S >= L) return false;

      byte[] hInput = new byte[64 + message.Length];
      Buffer.BlockCopy(signature, 0, hInput, 0, 32);
      Buffer.BlockCopy(pubKey, 0, hInput, 32, 32);
      Buffer.BlockCopy(message, 0, hInput, 64, message.Length);
      byte[] digest;
      using (var sha = SHA512.Create()) {
        digest = sha.ComputeHash(hInput);
      }
      BigInteger h = ModL(FromLEUnsigned(digest, 0, digest.Length));
      ExtPoint lhs = ScalarMult(BasePoint, S);
      ExtPoint rhs = Add(R, ScalarMult(A, h));
      return PointsEqual(lhs, rhs);
    }
  }
}
"@
    $numAsm = [System.Numerics.BigInteger].Assembly.Location
    Add-Type -TypeDefinition $ed25519Cs -ReferencedAssemblies @($numAsm) -ErrorAction Stop
  }
  return [ByFlx.Ed25519Verifier]::Verify($PubKeyBytes, $MessageBytes, $SigBytes)
}

function ConvertFrom-HexToBytes([string]$HexStr) {
  $len = $HexStr.Length / 2
  $out = New-Object byte[] $len
  for ($i = 0; $i -lt $len; $i++) {
    $out[$i] = [Convert]::ToByte($HexStr.Substring($i * 2, 2), 16)
  }
  return ,$out
}

function Join-ByteArrays([byte[]]$First, [byte[]]$Second) {
  $out = New-Object byte[] ($First.Length + $Second.Length)
  [Array]::Copy($First, 0, $out, 0, $First.Length)
  [Array]::Copy($Second, 0, $out, $First.Length, $Second.Length)
  return ,$out
}

  $ExpectedHash = ""
  if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey) -or -not [string]::IsNullOrWhiteSpace($ReleasePubKey2)) {
    if (-not (Test-Path $ManifestPath) -or -not (Test-Path $SigPath)) {
      throw "缺少签名清单或签名，已停止安装。"
    }
    $sigRawBytes = [System.IO.File]::ReadAllBytes($SigPath)
    $sigBytes = $null
    if ($sigRawBytes.Length -eq 64) {
      $sigBytes = $sigRawBytes
    } else {
      $sigText = ([System.Text.Encoding]::ASCII.GetString($sigRawBytes)).Trim()
      if ($sigText -match '^[0-9a-fA-F]{128}$') {
        $sigBytes = ConvertFrom-HexToBytes $sigText
      } else {
        $sigBytes = [Convert]::FromBase64String($sigText)
      }
    }
    if ($null -eq $sigBytes -or $sigBytes.Length -ne 64) {
      throw "签名长度无效，应为 64 字节。"
    }

    $manifestBytes = [System.IO.File]::ReadAllBytes($ManifestPath)
    $domPrefix = [System.Text.Encoding]::ASCII.GetBytes("BYTETIDE_AGENT_MANIFEST_V1:")
    $domBytes = Join-ByteArrays $domPrefix $manifestBytes

    $candidateKeys = @()
    if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey)) { $candidateKeys += $ReleasePubKey }
    if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey2) -and $ReleasePubKey2 -ne $ReleasePubKey) {
      $candidateKeys += $ReleasePubKey2
    }

    $sigVerified = $false
    $nativeVerifierAvailable = $true
    foreach ($candKey in $candidateKeys) {
      $pubKeyRaw = ConvertFrom-HexToBytes $candKey
      try {
        if ((Test-Ed25519SignatureNative $pubKeyRaw $domBytes $sigBytes) -or
            (Test-Ed25519SignatureNative $pubKeyRaw $manifestBytes $sigBytes)) {
          $sigVerified = $true
          break
        }
      } catch {
        $nativeVerifierAvailable = $false
        break
      }
    }

    # Optional fallback to openssl if native C# Add-Type is blocked (e.g. ConstrainedLanguageMode)
    if (-not $sigVerified -and -not $nativeVerifierAvailable) {
      $opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
      if (-not $opensslCmd) {
        throw "无法使用 .NET 或 OpenSSL 验证签名，已停止安装。"
      }
      $sigBinPath = Join-Path $TmpDir "manifest.sig.bin"
      [System.IO.File]::WriteAllBytes($sigBinPath, $sigBytes)
      $domPath = Join-Path $TmpDir "manifest.domain.bin"
      [System.IO.File]::WriteAllBytes($domPath, $domBytes)
      $spkiPrefix = [byte[]](0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00)
      $pubDerPath = Join-Path $TmpDir "release_pub.der"
      foreach ($candKey in $candidateKeys) {
        $pubBytes = Join-ByteArrays $spkiPrefix (ConvertFrom-HexToBytes $candKey)
        [System.IO.File]::WriteAllBytes($pubDerPath, $pubBytes)
        & $opensslCmd.Source pkeyutl -verify -pubin -keyform DER -inkey $pubDerPath -rawin -in $domPath -sigfile $sigBinPath 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
          $sigVerified = $true
          break
        }
        & $opensslCmd.Source pkeyutl -verify -pubin -keyform DER -inkey $pubDerPath -rawin -in $ManifestPath -sigfile $sigBinPath 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
          $sigVerified = $true
          break
        }
      }
    }

    if (-not $sigVerified) {
      throw "Ed25519 签名验证失败，已停止安装。"
    }
    Write-Info "Ed25519 签名验证通过。"
    $manifestObj = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifestObj.assets -or $null -eq $manifestObj.assets.$Platform -or ($manifestObj.assets.$Platform.sha256 -notmatch '^[0-9a-fA-F]{64}$')) {
      throw "签名清单中缺少 $Platform 校验值。"
    }
    $ExpectedHash = $manifestObj.assets.$Platform.sha256.ToLowerInvariant()
  } else {
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($Asset))$" } | Select-Object -First 1
    if (-not $ExpectedLine) { throw "找不到 $Asset 的校验记录。" }
    $ExpectedHash = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    if (Test-Path $ManifestPath) {
      try {
        $manifestObj = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
        $mHash = $manifestObj.assets.$Platform.sha256.ToLowerInvariant()
        if ($mHash -and $mHash -ne $ExpectedHash) {
          throw "SHA-256 不一致，校验清单与签名清单不匹配。"
        }
      } catch {
        if ($_.Exception.Message -like "*SHA-256 不一致*") { throw }
      }
    }
  }

  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
  if ($ActualHash -ne $ExpectedHash) {
    throw "SHA-256 不一致，已停止安装。"
  }
  Write-Info "SHA-256 校验通过： $($ActualHash.Substring(0,16))..."

  Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
  $tmpFullPrefix = ([System.IO.Path]::GetFullPath($TmpDir).TrimEnd('\', '/') + '\')
  $Extracted = Get-ChildItem -Path $TmpDir -Recurse -File -Include "byflx-agent*.exe","bytetide-agent*.exe" | Where-Object {
    [System.IO.Path]::GetFullPath($_.FullName).StartsWith($tmpFullPrefix, [System.StringComparison]::OrdinalIgnoreCase)
  } | Select-Object -First 1
  if (-not $Extracted) { throw "安装包中找不到 Agent 程序。" }

  & $Extracted.FullName -version | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "程序自检失败。" }

  if (!$Upgrade) {
    $Proposed = Get-NativePorts $Extracted.FullName 'install'
    $AllowRemote = Get-UpgradeConsent
    if ($AllowRemote -eq 'true') { Write-Info '已允许主站下发自动升级任务。' }
    else { Write-Info '已关闭自动升级。' }
  }
  $WasTaskRunning = $false
  $ExistingTaskBeforeUpgrade = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($ExistingTaskBeforeUpgrade -and $ExistingTaskBeforeUpgrade.State -eq "Running") {
    $WasTaskRunning = $true
  }
  if ($ExistingTaskBeforeUpgrade) { $PreviousTask = Export-ScheduledTask -TaskName $TaskName }
  Stop-ByFlxAgent
  $Replacing = $true
  # Stage the previous binaries and pending configuration only, never reset node data.
  foreach ($Path in @($BinPath, $NetworkFile, (Join-Path $DataDir 'install.ticket'))) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
      if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '不能替换链接文件。' }
      $Backup = Join-Path $TmpDir ([guid]::NewGuid().ToString('N'))
      Copy-Item -LiteralPath $Path -Destination $Backup
      $Backups[$Path] = $Backup
    } else {
      $Backups[$Path] = $null
    }
  }
  if (-not $Upgrade -and (Test-Path -LiteralPath $DataDir)) {
    $ExistingData = Get-Item -LiteralPath $DataDir -Force
    if ($ExistingData.PSIsContainer -eq $false -or ($ExistingData.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw '数据目录必须是普通目录，不能是符号链接。'
    }
    Move-Item -LiteralPath $DataDir -Destination $OldDataBackup
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    icacls $DataDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '设置全新数据目录权限失败。' }
    $DataWasReset = $true
  }
  Copy-Item -Force $Extracted.FullName $BinPath
  if (!$Upgrade) {
    Set-NativePorts $Proposed
    if ($Ticket) {
      $Ticket | & $Extracted.FullName -data-dir $DataDir -prepare-ticket
      if ($LASTEXITCODE -ne 0) { throw "写入安装票据失败。" }
    }
  }
  Write-Info "程序已安装：$BinPath"

  if ($Upgrade) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
      Start-ScheduledTask -TaskName $TaskName
      Write-Info "已重启计划任务 $TaskName。"
    } else {
      Write-Warn "未找到计划任务，请去掉 -Upgrade 后重新安装。"
    }
    exit 0
  }

  Write-Info "本机手动升级（管理员 PowerShell）：& '$BinPath' upgrade"
  $StatusFile = Join-Path $DataDir 'status.json'
  Remove-Item -LiteralPath $StatusFile -Force -ErrorAction SilentlyContinue

  # Remove any legacy Windows SCM service that could fail with Error 1053
  if (Get-Service -Name $LegacyServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $LegacyServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $LegacyServiceName | Out-Null
  }

  # LocalService needs write access only after explicit local consent.
  if ($AllowRemote -ne 'true') {
    icacls $InstallDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)RX" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
  } else {
    icacls $InstallDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)M" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
  }
  if ($LASTEXITCODE -ne 0) {
    throw "设置安装目录权限失败。"
  }

  # Scope INSTALL_MODE=script and GOMEMLIMIT=140MiB to the LocalService (S-1-5-19) environment hive
  if (Test-Path "Registry::HKEY_USERS\S-1-5-19\Environment") {
    Set-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "INSTALL_MODE" -Value "script" -Type String
    Set-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "GOMEMLIMIT" -Value "140MiB" -Type String
  }

  $ArgParts = @(
    "-managed",
    "-server `"$Server`"",
    "-data-dir $(ConvertTo-QuotedTaskPath $DataDir)",
    "-github-repo `"$Repo`"",
    "-allow-remote-upgrade=$AllowRemote",
    "-remote-upgrade-consent=$AllowRemote"
  )
  if (-not [string]::IsNullOrWhiteSpace($TlsCert)) {
    $ArgParts += "-tls-cert $(ConvertTo-QuotedTaskPath $TlsCert)"
  }
  if (-not [string]::IsNullOrWhiteSpace($TlsKey)) {
    $ArgParts += "-tls-key $(ConvertTo-QuotedTaskPath $TlsKey)"
  }
  $ArgList = $ArgParts -join " "
  if ($Dev) { $ArgList += " -dev" }

  $Action = New-ScheduledTaskAction -Execute $BinPath -Argument $ArgList -WorkingDirectory $DataDir
  $Trigger = New-ScheduledTaskTrigger -AtStartup
  # Use locale-independent well-known SID S-1-5-19 (NT AUTHORITY\LOCAL SERVICE) so Chinese/localized Windows works identically
  $Principal = New-ScheduledTaskPrincipal -UserId "S-1-5-19" -LogonType ServiceAccount -RunLevel Limited
  $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

  Register-ScheduledTask -TaskName $TaskName -Description "ByFlx Global Traffic Exchange Agent" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
  $Registered = $true
  Start-ScheduledTask -TaskName $TaskName
  Start-Sleep -Seconds 1
  $TaskState = (Get-ScheduledTask -TaskName $TaskName).State
  if ($TaskState -ne "Running") {
    throw "计划任务启动失败，当前状态：$TaskState。"
  }
  $Started = $true
  Write-Info "服务已启动，正在连接主站并验证入站能力…"
  $Retried = $false
  for ($i=0; $i -lt 30; $i++) {
    $state = $null
    if (Test-Path -LiteralPath $StatusFile) {
      try { $state = Get-Content -LiteralPath $StatusFile -Encoding UTF8 -Raw | ConvertFrom-Json }
      catch { Write-Verbose '等待状态更新。' }
      if ($state -and $state.state -eq 'rejected') {
        throw "主站拒绝接入（$($state.rejection_code)）。请检查账号状态、票据是否过期或已使用，再复制新命令。"
      }
      if ($state.online) {
        Write-Info "主站连接成功。公网端口：$($state.advertise_port)  本机端口：$($state.listen_port)"
        if ($state.port_managed) { Write-Info '端口由控制台托管，请在控制台修改。' }
        if ($state.reachability -eq 'public') { Write-Info '公网入站验证通过。'; return }
        if ($state.port_error -eq 'PORT_NOT_ALLOWED') { Write-Warn '平台不允许此端口，请修改端口。'; return }
        $selected = $Proposed | ConvertFrom-Json
        if (!$state.listen_port) {
          if ($selected.listen_port) { Write-Warn '端口监听失败，请检查端口占用。' }
          Write-Info '当前仅出站。'
          return
        }
        Write-Warn '入站验证未通过，当前仅出站。请检查 TCP 映射、安全组和防火墙。'
        if (!$Retried -and !$NonInteractive -and !$state.port_managed -and $selected.prefer_family -eq 6 -and
            [Environment]::UserInteractive -and ![Console]::IsInputRedirected -and
            (Read-Host '是否改用 IPv4 NAT 映射端口？[y/N]') -eq 'y') {
          $Retried = $true
          $Proposed = Get-NativePorts $Extracted.FullName 'edit'
          Set-NativePorts $Proposed
          Stop-ByFlxAgent
          Remove-Item -LiteralPath $StatusFile -Force -ErrorAction SilentlyContinue
          Start-ScheduledTask -TaskName $TaskName
          $i = -1
          continue
        }
        return
      }
    }
    Start-Sleep -Seconds 1
  }
  Write-Warn '服务已安装，尚未确认连接。请查看控制台或 Agent 日志。'
} catch {
  if ($Replacing -and !$Started) {
    Write-Warn '未能启动新版本，正在恢复原有程序和任务。'
    Stop-ByFlxAgent
    foreach ($Path in $Backups.Keys) {
      if ($Backups[$Path]) { Copy-Item -LiteralPath $Backups[$Path] -Destination $Path -Force }
      else { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue }
    }
    if ($DataWasReset) {
      Remove-Item -LiteralPath $DataDir -Recurse -Force -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $OldDataBackup) {
        Move-Item -LiteralPath $OldDataBackup -Destination $DataDir -Force
      }
    }
    if ($PreviousTask) {
      Register-ScheduledTask -TaskName $TaskName -Xml $PreviousTask -Force | Out-Null
      if ($WasTaskRunning) { Start-ScheduledTask -TaskName $TaskName }
    } elseif ($Registered) {
      Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
  }
  throw
} finally {
  Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
