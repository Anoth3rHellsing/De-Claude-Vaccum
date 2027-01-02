# Run in a fresh process with -NoProfile. No live scan or real account data.
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot '..\scripts\claude-privacy-tool.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $tool).Path,[ref]$null,[ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($fn in $ast.EndBlock.Statements) {
  if ($fn -is [Management.Automation.Language.FunctionDefinitionAst] -and
      $fn.Name -in 'Get-VersionClass','Compare-Ver','Find-PackageResources','Get-PackedFinch','Get-ClaudeDesktopCaches','Get-ClaudePackageData') {
    . ([scriptblock]::Create($fn.Extent.Text))
  }
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('vaccum-test-' + [guid]::NewGuid())
$env:LOCALAPPDATA = $root
$env:APPDATA = $root
$res = Join-Path $root 'app\resources'
$cache = Join-Path $root 'Packages\AnthropicPBC.Claude_demo\LocalCache\Roaming\Claude\Partitions\dummy\Cache'
New-Item -ItemType Directory -Path $res,$cache -Force | Out-Null
$path = Join-Path $res 'app.asar'
function Write-Fixture($body) {
  $bytes = [Text.Encoding]::ASCII.GetBytes($body)
  $pad = ($bytes.Length + 3) -band (-4)
  $w = [IO.BinaryWriter]::new([IO.File]::Create($path))
  try {
    foreach ($n in @(4,($pad+8),($pad+4),$bytes.Length)) { $w.Write([int]$n) }
    $w.Write($bytes)
    $w.Write([byte[]]::new($pad - $bytes.Length))
    $w.Write([byte]42)
  } finally { $w.Dispose() }
}
if ((Get-VersionClass '19.39161.7.0') -notlike 'known to ship*') { throw 'affected MSIX' }
if ((Get-VersionClass '19.39161.8.0') -notlike 'Umber Finch removed*') { throw 'fixed MSIX' }
Write-Fixture '{"files":{"resources":{"files":{"umber-finch.bin":{"size":1,"offset":"0"}}}}}'
if ((Find-PackageResources ([pscustomobject]@{InstallLocation=$root})) -ne $res) { throw 'MSIX path' }
if ((Get-PackedFinch $path) -ne 'present') { throw 'packed' }
if ((Get-ClaudePackageData).Name -ne 'AnthropicPBC.Claude_demo') { throw 'family' }
if (@(Get-ClaudeDesktopCaches) -notcontains $cache) { throw 'cache' }
Write-Fixture '{"files":{"other":{"size":1,"offset":"0"}}}'
if ((Get-PackedFinch $path) -notlike 'no matching*') { throw 'negative' }
Write-Fixture '{"files":{"umber-finch.bin":{"size":99,"offset":"0"}}}'
if ((Get-PackedFinch $path) -ne 'unknown') { throw 'bounds' }
'8 Windows regression checks passed'
