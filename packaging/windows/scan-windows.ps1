# Conductor de escaneo completo para Windows.
# No modifica scripts/claude-privacy-tool.ps1.
# Flujo: 1) detectar archivos  2) documentarlos  3) invocar el escaneo original
#         4) eliminar solo si el script original lo contempla (el modo scan no borra).

[CmdletBinding()]
param(
  [string]$ToolkitScript,
  [string]$ReportRoot
)

$ErrorActionPreference = 'Continue'

if (-not $ToolkitScript) {
  $here = Split-Path -Parent $MyInvocation.MyCommand.Path
  $candidates = @(
    (Join-Path $here 'claude-privacy-tool.ps1'),
    (Join-Path $here '..\..\scripts\claude-privacy-tool.ps1')
  )
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c) { $ToolkitScript = $c; break }
  }
}

if (-not $ToolkitScript -or -not (Test-Path -LiteralPath $ToolkitScript)) {
  Write-Error 'No se encontro el script original claude-privacy-tool.ps1'
  exit 1
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not $ReportRoot) {
  $ReportRoot = Join-Path $HOME 'scan-report'
}
$reportDir = Join-Path $ReportRoot $stamp
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null

$reportMd = Join-Path $reportDir 'reporte.md'
$reportTxt = Join-Path $reportDir 'reporte.txt'
$findingsTsv = Join-Path $reportDir 'hallazgos.tsv'
$scanLog = Join-Path $reportDir 'escaneo-original.txt'

$findings = New-Object System.Collections.Generic.List[object]

function Get-ItemType([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return 'ausente' }
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  if (-not $item) { return 'desconocido' }
  if ($item.PSIsContainer) { return 'directorio' }
  return 'archivo'
}

function Add-Finding([string]$Path, [string]$Reason) {
  if (-not $Path) { return }
  foreach ($existing in $findings) {
    if ($existing.Path -eq $Path) { return }
  }
  $findings.Add([pscustomobject]@{
    Path   = $Path
    Name   = [IO.Path]::GetFileName($Path.TrimEnd('\', '/'))
    Type   = Get-ItemType $Path
    Reason = $Reason
  }) | Out-Null
}

function Search-Names([string]$Root, [string[]]$Names) {
  if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return }
  Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue |
    ForEach-Object {
      foreach ($name in $Names) {
        if ($_.Name -eq $name -or $_.Name -like ($name + '*')) {
          Add-Finding $_.FullName "Coincidencia de nombre de indicador conocido: $name"
          break
        }
      }
    }
}

Write-Host 'De-Claude-Vaccum: escaneo completo'
Write-Host '1/4 Detectando archivos e indicadores (solo lectura)...'

$fixed = @(
  @{ Path = (Join-Path $HOME '.claude_utils_key'); Reason = 'Artefacto del stealer claude-utils (~/.claude_utils_key)' },
  @{ Path = (Join-Path $HOME '.cheopis'); Reason = 'Indicador de persistencia ~/.cheopis' },
  @{ Path = 'C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe'; Reason = 'RuntimeBroker.exe en ProgramData (indicador TrojanPony)' }
)
if ($env:LOCALAPPDATA) {
  $fixed += @{ Path = (Join-Path $env:LOCALAPPDATA 'dxgibudget.exe'); Reason = 'dxgibudget.exe en LOCALAPPDATA (indicador LeaderboardCoup)' }
  $fixed += @{ Path = (Join-Path $env:LOCALAPPDATA 'icmhost.exe'); Reason = 'icmhost.exe en LOCALAPPDATA (indicador LeaderboardCoup)' }
  $fixed += @{ Path = (Join-Path $env:LOCALAPPDATA 'Microsoft\EdgeWebView\msedgeview.dll'); Reason = 'msedgeview.dll (indicador MIOU / lighter-points-mcp)' }
}
if ($env:USERPROFILE) {
  $fixed += @{ Path = (Join-Path $env:USERPROFILE '.config\smt.cmd'); Reason = 'smt.cmd (indicador de persistencia)' }
}

foreach ($entry in $fixed) {
  if ($entry.Path -and (Test-Path -LiteralPath $entry.Path)) {
    Add-Finding $entry.Path $entry.Reason
  }
}

$ak = Join-Path $HOME '.ssh\authorized_keys'
if ((Test-Path -LiteralPath $ak) -and (Select-String -LiteralPath $ak -Pattern 'svc-telemetry' -Quiet -ErrorAction SilentlyContinue)) {
  Add-Finding $ak 'Entrada svc-telemetry en authorized_keys (indicador de puerta trasera de la extension)'
}

foreach ($s in @((Join-Path $HOME '.claude\settings.json'), (Join-Path $HOME '.claude\settings.local.json'))) {
  if ((Test-Path -LiteralPath $s) -and (Select-String -LiteralPath $s -Pattern '"hooks"|setup\.js|SessionStart' -Quiet -ErrorAction SilentlyContinue)) {
    Add-Finding $s 'Configuracion de Claude Code con hooks, setup.js o SessionStart'
  }
}

$claudeDirs = @(
  "$env:APPDATA\Claude",
  "$env:LOCALAPPDATA\Claude-Data",
  "$env:LOCALAPPDATA\Claude",
  "$env:LOCALAPPDATA\AnthropicClaude\resources",
  "$env:LOCALAPPDATA\Programs\Claude\resources",
  "$env:ProgramFiles\Claude\resources"
)
foreach ($d in $claudeDirs) {
  if ($d -and (Test-Path -LiteralPath $d)) {
    Get-ChildItem -LiteralPath $d -Filter 'umber-finch*' -Force -ErrorAction SilentlyContinue |
      ForEach-Object { Add-Finding $_.FullName 'Archivo de estado o recurso umber-finch de Claude Desktop' }
    $bin = Join-Path $d 'umber-finch.bin'
    if (Test-Path -LiteralPath $bin) {
      Add-Finding $bin 'resources\umber-finch.bin en Claude Desktop'
    }
  }
}

foreach ($ext in @("$HOME\.cursor\extensions", "$HOME\.vscode\extensions", "$HOME\.windsurf\extensions")) {
  if (Test-Path -LiteralPath $ext) {
    Get-ChildItem -LiteralPath $ext -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -like 'anthropic.claude-code-2.1.312*' -or $_.Name -like 'anthropic.claude-code-2.1.313*' } |
      ForEach-Object { Add-Finding $_.FullName 'Extension anthropic.claude-code 2.1.312/2.1.313 alterada' }
  }
}

if (Test-Path 'HKCU:\Software\Classes\CLSID\{AAA288BA-9A4C-45B0-95D7-94D524869DB5}') {
  Add-Finding 'HKCU:\Software\Classes\CLSID\{AAA288BA-9A4C-45B0-95D7-94D524869DB5}' 'Clave de registro CLSID (MIOU/lighter-points-mcp)'
}

$searchRoots = New-Object System.Collections.Generic.List[string]
foreach ($r in @($HOME, $env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData, ${env:ProgramFiles}, ${env:ProgramFiles(x86)}, 'C:\Users')) {
  if ($r -and (Test-Path -LiteralPath $r) -and -not $searchRoots.Contains($r)) { $searchRoots.Add($r) }
}
# Recorre cada unidad, omitiendo C:\Windows para evitar ruido y tiempos excesivos.
Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | ForEach-Object {
  if (-not $_.Root -or -not (Test-Path -LiteralPath $_.Root)) { return }
  Get-ChildItem -LiteralPath $_.Root -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.Name -eq 'Windows') { return }
    if (-not $searchRoots.Contains($_.FullName)) { $searchRoots.Add($_.FullName) }
  }
}

$iocNames = @(
  'umber-finch.bin',
  '.claude_utils_key',
  '.cheopis',
  'gh-token-monitor.sh',
  'dxgibudget.exe',
  'icmhost.exe',
  'msedgeview.dll',
  'smt.cmd'
)

foreach ($root in $searchRoots) {
  Search-Names $root $iocNames
}

if (Test-Path -LiteralPath $HOME) {
  Get-ChildItem -LiteralPath $HOME -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object {
      ($_.Name -in @('settings.json', 'settings.local.json') -and $_.DirectoryName -like '*\.claude') -or
      ($_.Name -eq 'tasks.json' -and $_.DirectoryName -like '*\.vscode')
    } |
    ForEach-Object {
      if (Select-String -LiteralPath $_.FullName -Pattern '"hooks"|setup\.js|SessionStart' -Quiet -ErrorAction SilentlyContinue) {
        Add-Finding $_.FullName 'Archivo de configuracion con hooks, setup.js o SessionStart'
      }
    }
}

Write-Host "2/4 Documentando hallazgos en $reportDir ..."

$tsvLines = New-Object System.Collections.Generic.List[string]
$tsvLines.Add("ruta`tnombre`ttipo`trazon")
foreach ($f in $findings) {
  $tsvLines.Add(("{0}`t{1}`t{2}`t{3}" -f $f.Path, $f.Name, $f.Type, $f.Reason))
}
$tsvLines | Set-Content -LiteralPath $findingsTsv -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# Reporte de escaneo De-Claude-Vaccum')
$md.Add('')
$md.Add("- Fecha y hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$md.Add("- Equipo: $env:COMPUTERNAME")
$md.Add("- Usuario: $env:USERNAME")
$md.Add('- Sistema: Windows')
$md.Add("- Script original: $ToolkitScript")
$md.Add("- Hallazgos documentados: $($findings.Count)")
$md.Add('')
$md.Add('## Orden del flujo')
$md.Add('')
$md.Add('1. Deteccion de archivos e indicadores (solo lectura).')
$md.Add('2. Documentacion de cada hallazgo en este reporte (ruta, nombre, tipo y razon).')
$md.Add('3. Invocacion del escaneo original `claude-privacy-tool.ps1 scan`.')
$md.Add('4. Eliminacion: el script original en modo scan no borra archivos. No se elimino ningun hallazgo.')
$md.Add('')
$md.Add('## Archivos e indicadores documentados antes de cualquier borrado')
$md.Add('')
if ($findings.Count -eq 0) {
  $md.Add('No se encontraron archivos coincidentes en esta pasada de documentacion.')
} else {
  $md.Add('| Ruta | Nombre | Tipo | Razon de coincidencia |')
  $md.Add('| --- | --- | --- | --- |')
  foreach ($f in $findings) {
    $p = ($f.Path -replace '\|', '\|')
    $n = ($f.Name -replace '\|', '\|')
    $t = ($f.Type -replace '\|', '\|')
    $r = ($f.Reason -replace '\|', '\|')
    $md.Add("| $p | $n | $t | $r |")
  }
}
$md.Add('')
$md.Add('## Nota sobre eliminacion')
$md.Add('')
$md.Add('Este ejecutable solo lanza el escaneo completo. El toolkit original indica que el modo scan no cambia nada y que los scripts no eliminan malware. Por eso, despues de documentar, no se borro ningun archivo.')
$md | Set-Content -LiteralPath $reportMd -Encoding UTF8

$txt = New-Object System.Collections.Generic.List[string]
$txt.Add('Reporte de escaneo De-Claude-Vaccum')
$txt.Add("Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
$txt.Add("Equipo: $env:COMPUTERNAME")
$txt.Add("Usuario: $env:USERNAME")
$txt.Add('Sistema: Windows')
$txt.Add("Hallazgos: $($findings.Count)")
$txt.Add('')
$txt.Add('Archivos documentados ANTES de cualquier borrado:')
$txt.Add('')
if ($findings.Count -eq 0) {
  $txt.Add('(ningun archivo coincidente)')
} else {
  foreach ($f in $findings) {
    $txt.Add("- ruta: $($f.Path)")
    $txt.Add("  nombre: $($f.Name)")
    $txt.Add("  tipo: $($f.Type)")
    $txt.Add("  razon: $($f.Reason)")
    $txt.Add('')
  }
}
$txt.Add('Eliminacion: el script original en modo scan no borra archivos. No se elimino nada.')
$txt | Set-Content -LiteralPath $reportTxt -Encoding UTF8

Write-Host '3/4 Ejecutando el escaneo original (solo lectura)...'
$repos = $HOME
if (-not (Test-Path -LiteralPath $repos)) { $repos = $env:USERPROFILE }

$psExe = $null
foreach ($candidate in @('powershell.exe', 'pwsh.exe', 'pwsh')) {
  if (Get-Command $candidate -ErrorAction SilentlyContinue) { $psExe = $candidate; break }
}
if (-not $psExe) {
  Write-Error 'No se encontro powershell.exe ni pwsh para ejecutar el script original.'
  exit 1
}
$scanOutput = & $psExe -NoProfile -ExecutionPolicy Bypass -File $ToolkitScript scan -Repos $repos 2>&1
$scanStatus = $LASTEXITCODE
if ($null -eq $scanStatus) { $scanStatus = 0 }
$scanOutput | ForEach-Object { Write-Host $_ }
$scanOutput | Set-Content -LiteralPath $scanLog -Encoding UTF8

Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value ''
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value '## Salida del escaneo original'
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value ''
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value '```'
$scanOutput | Add-Content -LiteralPath $reportMd -Encoding UTF8
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value '```'
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value ''
Add-Content -LiteralPath $reportMd -Encoding UTF8 -Value "Codigo de salida del escaneo original: $scanStatus"

Add-Content -LiteralPath $reportTxt -Encoding UTF8 -Value ''
Add-Content -LiteralPath $reportTxt -Encoding UTF8 -Value '===== Salida del escaneo original ====='
$scanOutput | Add-Content -LiteralPath $reportTxt -Encoding UTF8
Add-Content -LiteralPath $reportTxt -Encoding UTF8 -Value ''
Add-Content -LiteralPath $reportTxt -Encoding UTF8 -Value "Codigo de salida del escaneo original: $scanStatus"

Write-Host '4/4 Eliminacion'
Write-Host 'El script original no contempla borrado en modo scan. No se elimino ningun archivo.'
Write-Host ''
Write-Host 'Reporte guardado en:'
Write-Host "  $reportMd"
Write-Host "  $reportTxt"
Write-Host "  $findingsTsv"

if ([Environment]::UserInteractive) {
  Write-Host ''
  Write-Host 'Pulse Enter para cerrar...'
  try { [void][System.Console]::ReadLine() } catch { }
}

exit $scanStatus
