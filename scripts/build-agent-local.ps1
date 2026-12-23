# Build a standalone, signed installer directory without publishing the source repository.
[CmdletBinding()]
param(
  [string[]]$Platforms = @('linux-amd64','linux-arm64','linux-armv7','windows-amd64','windows-arm64','darwin-amd64','darwin-arm64'),
  [string]$Version = 'v1.8.4',
  [string]$Output = (Join-Path $PSScriptRoot '../dist/agent-local'),
  [string]$KeyDirectory = (Join-Path $HOME '.byflx-dev-signing')
)
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$') { throw 'Invalid version' }
$Output = [IO.Path]::GetFullPath($Output)
$KeyDirectory = [IO.Path]::GetFullPath($KeyDirectory)
if (($KeyDirectory + [IO.Path]::DirectorySeparatorChar).StartsWith(($Output + [IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)) {throw 'Keep signing keys outside the public directory'}
if (Test-Path -LiteralPath $Output) {throw "Output already exists: $Output. Choose an unused -Output path."}
$old = @($env:GOOS,$env:GOARCH,$env:GOARM,$env:CGO_ENABLED)
function Invoke-Checked([string]$Program,[string[]]$Arguments) {
  & $Program @Arguments
  if ($LASTEXITCODE) {throw "$Program failed ($LASTEXITCODE)"}
}
Push-Location (Join-Path $PSScriptRoot '..')
try {
  $work = Join-Path ([IO.Path]::GetTempPath()) ('byflx-build-'+[guid]::NewGuid())
  New-Item -ItemType Directory -Path $work,$Output,$KeyDirectory -Force | Out-Null
  $signer = Join-Path $work 'sign-release.exe'
  $key = Join-Path $KeyDirectory 'local.key'
  $pub = Join-Path $KeyDirectory 'local.pub'
  Invoke-Checked go @('build','-o',$signer,'./agent/cmd/sign-release')
  if (!(Test-Path -LiteralPath $key)) {Invoke-Checked $signer @('-keygen','-key-out',$key,'-pub-out',$pub)}
  $hex = [IO.File]::ReadAllText($pub).Trim()
  Invoke-Checked $signer @('-check-key','-key',$key,'-expect-pub',$hex)
  $env:CGO_ENABLED='0'
  foreach ($platform in $Platforms) {
    if ($platform -notmatch '^(linux-(amd64|arm64|armv7)|(windows|darwin)-(amd64|arm64))$') {throw "Unsupported target $platform"}
    $env:GOOS,$env:GOARCH = $platform.Split('-')
    $env:GOARM = $null
    if ($env:GOARCH -eq 'armv7') { $env:GOARCH='arm'; $env:GOARM='7' }
    $isWin = $env:GOOS -eq 'windows'
    $file = if ($isWin) {'byflx-agent.exe'} else {'byflx-agent'}
    $bin = Join-Path $work $file
    Write-Host "Building $platform"
    Invoke-Checked go @('build','-trimpath','-ldflags',"-s -w -X main.Version=$Version -X fluxnet/agent/internal/updater.ReleasePubKey1Hex=$hex",'-o',$bin,'./agent/cmd/agent')
    if ($isWin) { Compress-Archive -LiteralPath $bin -DestinationPath (Join-Path $Output "byflx-agent-$platform.zip") }
    else { Invoke-Checked tar @('-czf',(Join-Path $Output "byflx-agent-$platform.tar.gz"),'-C',$work,$file) }
  }
  foreach ($script in 'install-agent.sh','install-agent.ps1') {
    $body = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $script)).Replace('__BYFLX_RELEASE_PUBKEY_HEX__',$hex).Replace("`r`n","`n")
    [IO.File]::WriteAllText((Join-Path $Output $script),$body,[Text.UTF8Encoding]::new($script.EndsWith('.ps1')))
  }
  Invoke-Checked $signer @('-dir',$Output,'-version',$Version,'-key',$key)
  Invoke-Checked $signer @('-verify','-manifest',(Join-Path $Output 'manifest.json'),'-pub',$pub)
  Write-Host "Signed Agent packages: $Output"
} finally {
  $env:GOOS,$env:GOARCH,$env:GOARM,$env:CGO_ENABLED=$old
  Pop-Location
}
