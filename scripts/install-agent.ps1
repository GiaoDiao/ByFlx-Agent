#Requires -RunAsAdministrator
<#
.SYNOPSIS
  ByFlx Agent — Official Hardened Windows Installer & Upgrader (byflx.com · §6.4 / §8.5)
.DESCRIPTION
  Keyless auto-registration is disabled. For a new installation, register at https://byflx.com
  first to obtain your 32-character access key and supply it via -Key (or BYFLX_KEY).
.EXAMPLE
  irm https://github.com/GiaoDiao/ByFlx-Agent/releases/latest/download/install-agent.ps1 -OutFile install-agent.ps1
  .\install-agent.ps1 -Server "wss://edge.byflx.com/ws/agent" -Key "<32_CHAR_BYFLX_KEY>" -Port 49152 -OpenFirewall
#>
param(
  [string]$Server = $(if ($env:SERVER_URL) { $env:SERVER_URL } else { "wss://edge.byflx.com/ws/agent" }),
  [string]$Key = $(if ($env:BYFLX_KEY) { $env:BYFLX_KEY } else { $env:FLUX_KEY }),
  [int]$Port = $(if ($env:LISTEN_PORT) { [int]$env:LISTEN_PORT } else { 49152 }),
  [int]$AdvertisePort = $(if ($env:ADVERTISE_PORT) { [int]$env:ADVERTISE_PORT } else { 0 }),
  [double]$DailyGB = $(if ($env:DAILY_LIMIT_GB) { [double]::Parse($env:DAILY_LIMIT_GB, [System.Globalization.CultureInfo]::InvariantCulture) } else { 3 }),
  [double]$MonthlyGB = $(if ($env:MONTHLY_LIMIT_GB) { [double]::Parse($env:MONTHLY_LIMIT_GB, [System.Globalization.CultureInfo]::InvariantCulture) } else { 60 }),
  [int]$PerTaskMB = $(if ($env:PER_TASK_LIMIT_MB) { [int]$env:PER_TASK_LIMIT_MB } else { 50 }),
  [int]$MaxBwMbps = $(if ($env:MAX_BANDWIDTH_MBPS) { [int]$env:MAX_BANDWIDTH_MBPS } else { 20 }),
  [int]$MinInterval = $(if ($env:MIN_INTERVAL_SEC) { [int]$env:MIN_INTERVAL_SEC } else { 10 }),
  [int]$ResetDay = $(if ($env:MONTHLY_RESET_DAY) { [int]$env:MONTHLY_RESET_DAY } else { 1 }),
  [ValidateSet("even", "burst")][string]$PaceMode = $(if ($env:PACE_MODE) { $env:PACE_MODE.ToLowerInvariant() } else { "burst" }),
  [string]$TlsCert = $(if ($env:TLS_CERT_FILE) { $env:TLS_CERT_FILE } else { "" }),
  [string]$TlsKey = $(if ($env:TLS_KEY_FILE) { $env:TLS_KEY_FILE } else { "" }),
  [string]$Repo = $(if ($env:BYFLX_GITHUB_REPO) { $env:BYFLX_GITHUB_REPO } else { "__BYFLX_GITHUB_REPO__" }),
  [string]$Version = $(if ($env:BYFLX_VERSION) { $env:BYFLX_VERSION } else { "latest" }),
  [string]$Mirror = $(if ($env:GITHUB_MIRROR) { $env:GITHUB_MIRROR } else { "" }),
  [string]$ReleasePubKey = $(if ($env:BYFLX_RELEASE_PUBKEY_HEX) { $env:BYFLX_RELEASE_PUBKEY_HEX } else { "__BYFLX_RELEASE_PUBKEY_HEX__" }),
  [string]$ReleasePubKey2 = $(if ($env:BYFLX_RELEASE_PUBKEY_2_HEX) { $env:BYFLX_RELEASE_PUBKEY_2_HEX } else { "__BYFLX_RELEASE_PUBKEY_2_HEX__" }),
  [string]$InstallDir = "$env:ProgramData\ByFlx\bin",
  [string]$DataDir = $(if ($env:DATA_DIR) { $env:DATA_DIR } else { "$env:ProgramData\ByFlx\data" }),
  [switch]$ExplicitLimits,
  [switch]$Dev,
  [switch]$OpenFirewall,
  [switch]$NoRemoteUpgrade,
  [switch]$Upgrade,
  [switch]$Uninstall,
  [switch]$Purge
)

$ErrorActionPreference = "Stop"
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
function Write-Warn($msg) { Write-Host "[ByFlx WARN] $msg" -ForegroundColor Yellow }

# Strict parameter validation to prevent ScheduledTask argument injection and unsafe -Purge paths (AGENT-09, AGENT-10)
function Assert-SafeParam([string]$Name, [string]$Value, [switch]$AllowSpaces) {
  if ([string]::IsNullOrEmpty($Value)) { return }
  if ($Value -match '[\x00-\x1F\x7F"`''$;|&<>]') {
    throw "Unsafe characters rejected in -$Name."
  }
  if (-not $AllowSpaces -and $Value -match '\s') {
    throw "Whitespace rejected in -$Name."
  }
  if ($Value -match '\.\.') {
    throw "Path traversal ('..') rejected in -$Name."
  }
}

function Assert-SafePurgePath([string]$PathToCheck, [string]$Label) {
  $full = [System.IO.Path]::GetFullPath($PathToCheck).TrimEnd('\', '/')
  $root = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
  if ([string]::IsNullOrWhiteSpace($full) -or $full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing -Purge on drive root path for ${Label}: $full"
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
      throw "Refusing -Purge on protected system directory for ${Label}: $full"
    }
  }
  $leaf = Split-Path $full -Leaf
  if ($leaf -notmatch '(?i)(byflx|fluxnet|bytetide)') {
    throw "Refusing -Purge on non-ByFlx directory for ${Label}: $full"
  }
  return $full
}

function Test-ByFlxKeyFormat([string]$Candidate) {
  if ($Candidate -notmatch '^[A-Za-z0-9]{32}$') { return $false }
  $lower = $Candidate.ToLowerInvariant()
  foreach ($ch in @('b', 'y', 'f', 'l', 'x')) {
    if ($lower.IndexOf($ch) -lt 0) { return $false }
  }
  return $true
}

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
  throw "Invalid -Repo: expected owner/repo format (got $Repo)."
}
if ($Version -notmatch '^(latest|v?[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9._-]+)?)$') {
  throw "Invalid -Version tag: $Version"
}
if (-not [string]::IsNullOrWhiteSpace($Mirror) -and ($Mirror -notmatch '^https://')) {
  throw "Invalid -Mirror URL: plain http:// is forbidden; must use https://."
}
if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey) -and ($ReleasePubKey -notmatch '^[0-9a-fA-F]{64}$')) {
  throw "Invalid -ReleasePubKey: expected 64-character hex Ed25519 public key."
}
if (-not [string]::IsNullOrWhiteSpace($ReleasePubKey2) -and ($ReleasePubKey2 -notmatch '^[0-9a-fA-F]{64}$')) {
  throw "Invalid -ReleasePubKey2: expected 64-character hex Ed25519 public key."
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
function Get-NormalizedTaskPath([string]$PathValue) {
  if ([string]::IsNullOrWhiteSpace($PathValue)) { return "" }
  $FullPath = [System.IO.Path]::GetFullPath($PathValue)
  $Trimmed = $FullPath.TrimEnd('\', '/')
  if ($Trimmed -match '^[A-Za-z]:$') { return "$Trimmed\" }
  return $Trimmed
}

function ConvertTo-QuotedTaskPath([string]$PathValue) {
  # Double trailing backslashes for a quoted drive root (e.g. "C:\\").
  return '"' + ($PathValue -replace '(\\+)$', '$1$1') + '"'
}

$DataDir = Get-NormalizedTaskPath $DataDir
$TlsCert = Get-NormalizedTaskPath $TlsCert
$TlsKey = Get-NormalizedTaskPath $TlsKey
$BinPath = Join-Path $InstallDir "byflx-agent.exe"

if ($DailyGB -lt 0) { throw "DailyGB must be >= 0 (0 = unlimited)." }
if ($MonthlyGB -lt 0) { throw "MonthlyGB must be >= 0 (0 = unlimited)." }
if ($PerTaskMB -lt 1) { throw "PerTaskMB must be >= 1." }
if ($MaxBwMbps -lt 0) { throw "MaxBwMbps must be >= 0 (0 = unlimited)." }
if ($MinInterval -lt 0) { throw "MinInterval must be >= 0." }
if ($ResetDay -lt 1 -or $ResetDay -gt 28) { throw "ResetDay must be between 1 and 28." }

if ($AdvertisePort -lt 0 -or ($AdvertisePort -gt 0 -and ($AdvertisePort -lt 1024 -or $AdvertisePort -gt 65535))) {
  throw "AdvertisePort must be 0 (inherit -Port) or between 1024 and 65535."
}
if ($Port -eq 0) {
  if ($PSBoundParameters.ContainsKey("AdvertisePort") -and $AdvertisePort -ne 0) {
    Write-Warn "-Port 0 (NAT mode) overrides -AdvertisePort $AdvertisePort -> 0."
  }
  $AdvertisePort = 0
} elseif ($PSBoundParameters.ContainsKey("Port") -and -not $PSBoundParameters.ContainsKey("AdvertisePort")) {
  $AdvertisePort = $Port
} elseif ($AdvertisePort -eq 0) {
  $AdvertisePort = $Port
}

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
    Write-Info "ByFlx Agent purged completely."
  } else {
    Write-Info "ByFlx Agent uninstalled (persistent keys in $DataDir kept)."
  }
  exit 0
}

if (-not $Upgrade -and [string]::IsNullOrWhiteSpace($Server)) {
  throw "Missing -Server <wss://your-domain/ws/agent>."
}
if (-not $Upgrade) {
  $ServerUri = $null
  if (-not [Uri]::TryCreate($Server, [UriKind]::Absolute, [ref]$ServerUri) -or
      [string]::IsNullOrWhiteSpace($ServerUri.Host) -or $ServerUri.UserInfo -or $ServerUri.Fragment -or
      ($ServerUri.Scheme -ne "wss" -and -not ($Dev -and $ServerUri.Scheme -eq "ws" -and $ServerUri.IsLoopback))) {
    throw "Invalid -Server URL: use wss://, or explicitly set -Dev for loopback ws://."
  }
} else {
  $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  foreach ($ExistingAction in $ExistingTask.Actions) {
    if ($ExistingAction.Arguments -match '(?:^|\s)-server\s+"?ws://' -and
        $ExistingAction.Arguments -notmatch '(?:^|\s)-dev(?:=true)?(?:\s|$)') {
      throw "The existing task uses ws:// without -dev. Reinstall with -Dev for loopback development, or supply a wss:// URL."
    }
  }
}
if (-not $Upgrade) {
  $TrimmedKey = if ($null -ne $Key) { $Key.Trim() } else { "" }
  $ExistingKeyPath = Join-Path $DataDir "access.key"
  if (-not [string]::IsNullOrWhiteSpace($TrimmedKey)) {
    if (-not (Test-ByFlxKeyFormat $TrimmedKey)) {
      throw "Invalid -Key / BYFLX_KEY: expected a 32-character alphanumeric ByFlx access key registered at https://byflx.com."
    }
    $Key = $TrimmedKey
  } else {
    $ExistingKey = ""
    if (Test-Path $ExistingKeyPath) {
      $RawExistingKey = Get-Content -Path $ExistingKeyPath -Raw -ErrorAction SilentlyContinue
      if ($null -ne $RawExistingKey) { $ExistingKey = $RawExistingKey.Trim() }
    }
    if ([string]::IsNullOrWhiteSpace($ExistingKey)) {
      throw "Missing required -Key (or BYFLX_KEY). Keyless auto-registration is disabled. Please register at https://byflx.com first to obtain your 32-character access key, then re-run with -Key '<32_CHAR_BYFLX_KEY>'."
    }
    if (-not (Test-ByFlxKeyFormat $ExistingKey)) {
      throw "Existing $ExistingKeyPath is invalid. Please pass a valid 32-character -Key registered at https://byflx.com."
    }
    Write-Info "Reusing existing access key from $ExistingKeyPath."
  }
}
if ($Port -ne 0 -and ($Port -lt 1024 -or $Port -gt 65535)) {
  throw "Port must be 0 (NAT mode) or between 1024 and 65535."
}

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

# Immediately strip inherited BUILTIN\Users permissions on $DataDir BEFORE writing access.key (eliminates TOCTOU, AGENT-09)
# Locale-independent well-known SIDs: *S-1-5-19 = LocalService, *S-1-5-32-544 = Administrators, *S-1-5-18 = SYSTEM
icacls $DataDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Failed to harden ACL on $DataDir via icacls."
}

$BaseUrl = if ($Version -eq "latest") {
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
  default { throw "Unsupported Windows architecture: $HostArch. Use a 64-bit Windows host." }
}
$Asset = "byflx-agent-$Platform.zip"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("byflx-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Asset
  $SumsPath = Join-Path $TmpDir "SHA256SUMS"
  $ManifestPath = Join-Path $TmpDir "manifest.json"
  $SigPath = Join-Path $TmpDir "manifest.json.sig"

  Write-Info "Downloading $Asset from $Repo ($Version)..."
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath
  try { Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/manifest.json" -OutFile $ManifestPath } catch {}
  try { Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/manifest.json.sig" -OutFile $SigPath } catch {}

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
      throw "manifest.json or manifest.json.sig missing; refusing unverified installation when -ReleasePubKey is set."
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
      throw "Invalid manifest.json.sig length (expected 64-byte Ed25519 signature)."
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
        throw "Native .NET Ed25519 verification unavailable and openssl not found in PATH; refusing unverified installation."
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
      throw "Offline Ed25519 signature verification FAILED for manifest.json.sig!"
    }
    Write-Info "Offline Ed25519 manifest.json.sig verified."
    $manifestObj = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $manifestObj.assets -or $null -eq $manifestObj.assets.$Platform -or ($manifestObj.assets.$Platform.sha256 -notmatch '^[0-9a-fA-F]{64}$')) {
      throw "Signed manifest.json does not contain a valid SHA-256 entry for $Platform."
    }
    $ExpectedHash = $manifestObj.assets.$Platform.sha256.ToLowerInvariant()
  } else {
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($Asset))$" } | Select-Object -First 1
    if (-not $ExpectedLine) { throw "Checksum entry for $Asset not found in SHA256SUMS." }
    $ExpectedHash = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    if (Test-Path $ManifestPath) {
      try {
        $manifestObj = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
        $mHash = $manifestObj.assets.$Platform.sha256.ToLowerInvariant()
        if ($mHash -and $mHash -ne $ExpectedHash) {
          throw "SHA-256 mismatch between SHA256SUMS and manifest.json!"
        }
      } catch {
        if ($_.Exception.Message -like "*SHA-256 mismatch*") { throw }
      }
    }
  }

  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
  if ($ActualHash -ne $ExpectedHash) {
    throw "SHA-256 mismatch! expected=$ExpectedHash actual=$ActualHash"
  }
  Write-Info "SHA-256 verified: $($ActualHash.Substring(0,16))..."

  Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
  $tmpFullPrefix = ([System.IO.Path]::GetFullPath($TmpDir).TrimEnd('\', '/') + '\')
  $Extracted = Get-ChildItem -Path $TmpDir -Recurse -File -Include "byflx-agent*.exe","bytetide-agent*.exe" | Where-Object {
    [System.IO.Path]::GetFullPath($_.FullName).StartsWith($tmpFullPrefix, [System.StringComparison]::OrdinalIgnoreCase)
  } | Select-Object -First 1
  if (-not $Extracted) { throw "byflx-agent.exe not found inside archive." }

  & $Extracted.FullName -version | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Downloaded binary failed -version self-check." }

  Stop-ByFlxAgent
  Copy-Item -Force $Extracted.FullName $BinPath
  Write-Info "Installed binary -> $BinPath"
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

if ($Upgrade) {
  $configKeys = @("Server", "Key", "Port", "AdvertisePort", "DailyGB", "MonthlyGB", "PerTaskMB", "MaxBwMbps", "MinInterval", "ResetDay", "PaceMode", "TlsCert", "TlsKey", "Dev", "ExplicitLimits", "NoRemoteUpgrade", "OpenFirewall")
  $passedConfigKeys = @($configKeys | Where-Object { $PSBoundParameters.ContainsKey($_) })
  if ($passedConfigKeys.Count -gt 0) {
    Write-Warn "-Upgrade only upgrades the binary in-place; config parameters ($($passedConfigKeys -join ', ')) are not applied to the existing scheduled task. Re-run without -Upgrade to update configuration."
  }
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Info "Restarted scheduled task $TaskName."
  } else {
    Write-Warn "Scheduled task $TaskName not registered; re-run without -Upgrade to register startup task."
  }
  exit 0
}

if ($OpenFirewall -and $Port -gt 0) {
  Remove-NetFirewallRule -DisplayName $FwRuleName -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName $FwRuleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
  Write-Info "Opened Windows Firewall inbound TCP port $Port."
}

$AllowRemote = if ($NoRemoteUpgrade) { "false" } else { "true" }
# Persist BYFLX_KEY to restricted access.key inside already-hardened $DataDir (zero TOCTOU, zero BUILTIN\Users access)
if (-not [string]::IsNullOrWhiteSpace($Key)) {
  $AccessKeyPath = Join-Path $DataDir "access.key"
  Set-Content -Path $AccessKeyPath -Value $Key.Trim() -Encoding ASCII -NoNewline
  icacls $AccessKeyPath /inheritance:r /grant:r "*S-1-5-19:(R,W)" "*S-1-5-32-544:(F)" "*S-1-5-18:(F)" /Q | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to harden ACL on $AccessKeyPath via icacls."
  }
}

# Remove any legacy Windows SCM service that could fail with Error 1053
if (Get-Service -Name $LegacyServiceName -ErrorAction SilentlyContinue) {
  Stop-Service -Name $LegacyServiceName -Force -ErrorAction SilentlyContinue
  sc.exe delete $LegacyServiceName | Out-Null
}

# Lock down InstallDir ACL (read-only for LocalService if -NoRemoteUpgrade)
if ($NoRemoteUpgrade) {
  icacls $InstallDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)RX" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
} else {
  icacls $InstallDir /inheritance:r /grant:r "*S-1-5-19:(OI)(CI)M" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" /Q | Out-Null
}
if ($LASTEXITCODE -ne 0) {
  throw "Failed to harden ACL on $InstallDir via icacls."
}

# Scope INSTALL_MODE=script and GOMEMLIMIT=140MiB to the LocalService (S-1-5-19) environment hive
if (Test-Path "Registry::HKEY_USERS\S-1-5-19\Environment") {
  Set-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "INSTALL_MODE" -Value "script" -Type String
  Set-ItemProperty -Path "Registry::HKEY_USERS\S-1-5-19\Environment" -Name "GOMEMLIMIT" -Value "140MiB" -Type String
}

# Format all numeric/float arguments using InvariantCulture so non-English locales (e.g. de-DE/fr-FR) never emit comma decimals
$InvCulture = [System.Globalization.CultureInfo]::InvariantCulture
$PortStr = $Port.ToString($InvCulture)
$AdvertisePortStr = $AdvertisePort.ToString($InvCulture)
$DailyGBStr = $DailyGB.ToString($InvCulture)
$MonthlyGBStr = $MonthlyGB.ToString($InvCulture)
$PerTaskMBStr = $PerTaskMB.ToString($InvCulture)
$MaxBwMbpsStr = $MaxBwMbps.ToString($InvCulture)
$MinIntervalStr = $MinInterval.ToString($InvCulture)
$ResetDayStr = $ResetDay.ToString($InvCulture)

$HasExplicitLimits = $ExplicitLimits.IsPresent -or
  $PSBoundParameters.ContainsKey("DailyGB") -or
  $PSBoundParameters.ContainsKey("MonthlyGB") -or
  $PSBoundParameters.ContainsKey("PerTaskMB") -or
  $PSBoundParameters.ContainsKey("MaxBwMbps") -or
  $PSBoundParameters.ContainsKey("MinInterval") -or
  $PSBoundParameters.ContainsKey("ResetDay") -or
  $PSBoundParameters.ContainsKey("PaceMode")

$ArgParts = @(
  "-server `"$Server`"",
  "-port $PortStr",
  "-advertise-port $AdvertisePortStr",
  "-data-dir $(ConvertTo-QuotedTaskPath $DataDir)",
  "-github-repo `"$Repo`"",
  "-daily-gb $DailyGBStr",
  "-monthly-gb $MonthlyGBStr",
  "-per-task-mb $PerTaskMBStr",
  "-max-bw-mbps $MaxBwMbpsStr",
  "-min-interval $MinIntervalStr",
  "-reset-day $ResetDayStr",
  "-pace-mode $PaceMode",
  "-allow-remote-upgrade=$AllowRemote"
)
if (-not [string]::IsNullOrWhiteSpace($TlsCert)) {
  $ArgParts += "-tls-cert $(ConvertTo-QuotedTaskPath $TlsCert)"
}
if (-not [string]::IsNullOrWhiteSpace($TlsKey)) {
  $ArgParts += "-tls-key $(ConvertTo-QuotedTaskPath $TlsKey)"
}
if ($HasExplicitLimits) {
  $ArgParts += "-explicit-limits"
}
$ArgList = $ArgParts -join " "
if ($Dev) { $ArgList += " -dev" }

$Action = New-ScheduledTaskAction -Execute $BinPath -Argument $ArgList -WorkingDirectory $DataDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
# Use locale-independent well-known SID S-1-5-19 (NT AUTHORITY\LOCAL SERVICE) so Chinese/localized Windows works identically
$Principal = New-ScheduledTaskPrincipal -UserId "S-1-5-19" -LogonType ServiceAccount -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Description "ByFlx Global Traffic Exchange Agent" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 1
$TaskState = (Get-ScheduledTask -TaskName $TaskName).State
if ($TaskState -ne "Running") {
  throw "ByFlx Agent scheduled task failed to enter Running state (current state: $TaskState)."
}
Write-Info "ByFlx Agent scheduled task registered and running under NT AUTHORITY\LocalService."
Write-Warn "Ensure your cloud security group allows inbound TCP port $AdvertisePort (otherwise node operates in NAT mode)."
