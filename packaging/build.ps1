# Run from a fresh PowerShell process on Windows with Go on PATH.
param([string]$OutDir = (Join-Path $PSScriptRoot '..\dist'))
$ErrorActionPreference='Stop'
$env:CGO_ENABLED='0'
$env:GOTOOLCHAIN='local'
$env:GOPROXY='off'
$dest=[IO.Directory]::CreateDirectory($OutDir).FullName
Set-Location (Join-Path $PSScriptRoot '..\scanner')
go mod verify
if ($LASTEXITCODE) { throw 'dependency verification failed' }
go test -count=1 ./...
if ($LASTEXITCODE) { throw 'tests failed' }
go vet ./...
if ($LASTEXITCODE) { throw 'vet failed' }
$sums = foreach ($os in 'windows','darwin') {
  foreach ($arch in 'amd64','arm64') {
    $env:GOOS=$os
    $env:GOARCH=$arch
    $name = "DeClaudeVaccum-Scan-$os-$arch"
    if ($os -eq 'windows') { $name += '.exe' }
    $file=Join-Path $dest $name
    if (Test-Path -LiteralPath $file) { throw "Output exists: $name" }
    go build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w -buildid=' -o $file .
    if ($LASTEXITCODE) { throw "build failed: $name" }
    "$((Get-FileHash $file).Hash.ToLowerInvariant())  $name"
  }
}
$notice=Join-Path $dest 'THIRD_PARTY_NOTICES.txt'
if (Test-Path $notice) { throw 'Output exists: notices' }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\THIRD_PARTY_NOTICES.txt') -Destination $notice
$sums += "$((Get-FileHash $notice).Hash.ToLowerInvariant())  THIRD_PARTY_NOTICES.txt"
$sums | Out-File (Join-Path $dest 'SHA256SUMS') -Encoding ascii -NoClobber
$sums
