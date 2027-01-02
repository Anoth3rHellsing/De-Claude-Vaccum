<#
.SYNOPSIS
  Scan for Claude data-collection components and known Claude-impersonation malware,
  and optionally block Sift/tracker domains via the Windows hosts file.

.DESCRIPTION
  Default mode is Scan and is read-only.
    .\claude-privacy-tool.ps1 scan [-Repos DIR]
    .\claude-privacy-tool.ps1 titles           # list titles in cached Claude Desktop requests to Sift
    .\claude-privacy-tool.ps1 block [-DryRun] [-HostsFile FILE] [-IncludeSiftSite] [-IncludeCore] [-ClaudeCodeOptOut]
    .\claude-privacy-tool.ps1 unblock [-DryRun] [-HostsFile FILE]
    .\claude-privacy-tool.ps1 export [-Format pihole|adguard|nextdns|hosts] [-IncludeSiftSite]

  block and unblock need an elevated (Administrator) PowerShell unless -DryRun or a custom -HostsFile is used.
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [ValidateSet('scan', 'titles', 'block', 'unblock', 'export', 'help')]
  [string]$Mode = 'scan',
  [string]$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts",
  [switch]$DryRun,
  [switch]$IncludeSiftSite,
  [switch]$IncludeCore,
  [switch]$ClaudeCodeOptOut,
  [string]$Repos,
  [ValidateSet('pihole', 'adguard', 'nextdns', 'hosts')]
  [string]$Format = 'hosts'
)

$ErrorActionPreference = 'Continue'
$Version = '1.1.0'
$BeginMark = '# BEGIN claude-privacy-tool block'
$EndMark = '# END claude-privacy-tool block'

# Sift tracker endpoints used by Claude (blocked by default).
$DefaultBlock = @(
  's-cdn.anthropic.com',    # Anthropic-owned alias (CNAME) for Sift's b-0.hexagon-cdn.com
  'b-0.hexagon-cdn.com',    # Sift CDN host that s-cdn.anthropic.com points to
  'hexagon-cdn.com',        # Sift CDN parent domain (from the X post)
  'hexagon-analytics.com'   # Sift default analytics endpoint bundled in s.js
)
# Sift's own websites / API parent domains (opt-in with -IncludeSiftSite).
$SiftSite = @('sift.com', 'siftscience.com', 'api3.siftscience.com')
# Core Claude domains: blocking breaks Claude. Only with -IncludeCore.
$Core = @('claude.ai', 'api.anthropic.com')

function Get-BlockList {
  $list = @($DefaultBlock)
  if ($IncludeSiftSite) { $list += $SiftSite }
  if ($IncludeCore) { $list += $Core }
  return $list
}

function Write-Ok($m)   { Write-Host "  [ok]   $m" }
function Write-Warn2($m) { Write-Host "  [warn] $m" -ForegroundColor Yellow }
function Write-Info($m) { Write-Host "  [info] $m" }
function Write-Hdr($m)  { Write-Host ""; Write-Host "== $m" }

function Compare-Ver([string]$a, [string]$b) {
  try { return ([version]$a).CompareTo([version]$b) } catch { return $null }
}

function Get-VersionClass([string]$v) {
  if ($v -match '^(\d+\.\d+\.\d+)\.0$') { $v = $Matches[1] }
  if ($v -match '^19\.28495\.' -or $v -match '^19\.39161\.[0-7]$' -or $v -match '^19\.56994\.' -or $v -match '^20\.3155\.[01]$') {
    return 'known to ship Umber Finch (Enjoy version table / Anthropic help page)'
  }
  if ($v -eq '20.3155.2' -or $v -eq '19.39161.8') {
    return 'Umber Finch removed; Glistening Summit still bundled (switched off by default)'
  }
  $c1 = Compare-Ver $v '20.10192.1'
  $c2 = Compare-Ver $v '20.9373.0'
  if (($null -ne $c1 -and $c1 -ge 0) -or ($null -ne $c2 -and $c2 -ge 0)) {
    return 'at or above a fixed build (Umber Finch removed; Glistening Summit gone from 20.10192.x)'
  }
  $c3 = Compare-Ver $v '19.28495.1'
  if ($null -ne $c3 -and $c3 -lt 0) { return 'older than the first Umber Finch build seen (19.28495.1, Dec 15); Glistening Summit and Sift may be present' }
  return 'unknown; check the bundle contents (channels overlap, e.g. 19.56994.1 still had Umber Finch)'
}

function Get-RefCount([string]$file, [string]$pattern) {
  if (-not (Test-Path -LiteralPath $file)) { return 'n/a' }
  try {
    $text = [System.IO.File]::ReadAllText($file, [System.Text.Encoding]::GetEncoding(28591))
    return ([regex]::Matches($text, [regex]::Escape($pattern))).Count
  } catch { return 'error' }
}

function Get-HostsLines {
  if (Test-Path -LiteralPath $HostsFile) { return @(Get-Content -LiteralPath $HostsFile) }
  return @()
}

function Remove-ManagedBlock([string[]]$lines) {
  $out = New-Object System.Collections.Generic.List[string]
  $skip = $false
  foreach ($l in $lines) {
    if ($l.Contains($BeginMark)) { $skip = $true; continue }
    if ($l.Contains($EndMark)) { $skip = $false; continue }
    if (-not $skip) { $out.Add($l) }
  }
  return $out.ToArray()
}

function Test-CanWrite {
  if ($DryRun) { return $true }
  try {
    $fs = [System.IO.File]::Open($HostsFile, 'Open', 'ReadWrite')
    $fs.Close()
    return $true
  } catch {
    Write-Error "Cannot write $HostsFile. Run PowerShell as Administrator, or use -DryRun."
    return $false
  }
}

function Backup-Hosts {
  $stamp = Get-Date -Format 'yyyyMMddHHmmssfff'
  $b = "$HostsFile.bak.claude-privacy-tool.$stamp"
  Copy-Item -LiteralPath $HostsFile -Destination $b -Force
  return $b
}

function Clear-DnsCacheSafe {
  if ($DryRun) { Write-Info '(dry-run) would flush DNS cache'; return }
  $default = "$env:SystemRoot\System32\drivers\etc\hosts"
  if ($HostsFile -ne $default) { Write-Info 'custom hosts file: DNS cache not flushed'; return }
  try { Clear-DnsClientCache -ErrorAction Stop; Write-Info 'DNS cache flushed' } catch { ipconfig /flushdns | Out-Null; Write-Info 'DNS cache flush attempted' }
}

function Set-ClaudeCodeOptOut {
  $f = Join-Path $HOME '.claude\settings.json'
  if ($DryRun) { Write-Info "(dry-run) would set DISABLE_TELEMETRY=1 and DISABLE_ERROR_REPORTING=1 in $f"; return }
  $dir = Split-Path $f
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
  $data = [pscustomobject]@{}
  if (Test-Path -LiteralPath $f) {
    Copy-Item -LiteralPath $f -Destination "$f.bak.claude-privacy-tool.$(Get-Date -Format 'yyyyMMddHHmmss')"
    $raw = Get-Content -LiteralPath $f -Raw
    if ($raw -and $raw.Trim()) { $data = $raw | ConvertFrom-Json }
  }
  if (-not ($data.PSObject.Properties.Name -contains 'env')) { $data | Add-Member -NotePropertyName env -NotePropertyValue ([pscustomobject]@{}) }
  foreach ($k in @('DISABLE_TELEMETRY', 'DISABLE_ERROR_REPORTING')) {
    if ($data.env.PSObject.Properties.Name -contains $k) { $data.env.$k = '1' } else { $data.env | Add-Member -NotePropertyName $k -NotePropertyValue '1' }
  }
  $data | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $f -Encoding UTF8
  Write-Ok "wrote telemetry opt-out to $f"
}

# Only parse the ASAR index. The standalone scanner also verifies the payload hash.
function Get-PackedFinch([string]$path) {
  $br = $null
  try {
    $br = [IO.BinaryReader]::new([IO.File]::OpenRead($path))
    if ($br.ReadUInt32() -ne 4) { return 'unknown' }
    $start = 8L + $br.ReadUInt32()
    if ($br.ReadUInt32() + 12L -ne $start) { return 'unknown' }
    $n = $br.ReadUInt32()
    if ($n -gt 32MB -or $n + 16L -gt $start -or $start -gt $br.BaseStream.Length) { return 'unknown' }
    $header = [Text.Encoding]::UTF8.GetString($br.ReadBytes($n)) | ConvertFrom-Json -ErrorAction Stop
    if (-not $header.files) { return 'unknown' }
    foreach ($item in @($header.files.resources.files.'umber-finch.bin', $header.files.'umber-finch.bin')) {
      if ($null -eq $item) { continue }
      if ($item.unpacked) { return 'unpacked entry' }
      if ($item.offset -notmatch '^\d+$' -or [long]$item.size -le 0 -or
          [long]$item.offset -gt ($br.BaseStream.Length - $start - [long]$item.size)) { return 'unknown' }
      return 'present'
    }
    return 'no matching entry at standard paths'
  } catch { return 'unknown' }
  finally { if ($br) { $br.Dispose() } }
}

function Get-ClaudePackageData {
  Get-ChildItem -LiteralPath "$env:LOCALAPPDATA\Packages" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^(AnthropicPBC\.)?Claude_' }
}

function Find-PackageResources($package) {
  if ($package.InstallLocation) {
    foreach ($sub in @('app\resources','resources')) {
      $dir = Join-Path $package.InstallLocation $sub
      if (Test-Path -LiteralPath (Join-Path $dir 'app.asar') -PathType Leaf) { return $dir }
    }
  }
}

function Invoke-Scan {
  Write-Host "claude-privacy-tool $Version - read-only scan ($(Get-Date -Format 'yyyy-MM-dd HH:mm')) on Windows"

  Write-Hdr 'Claude Desktop'
  $candidates = @(
    "$env:LOCALAPPDATA\AnthropicClaude",
    "$env:LOCALAPPDATA\Programs\Claude",
    "$env:ProgramFiles\Claude"
  )
  $res = $null
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath (Join-Path $c 'resources'))) { $res = Join-Path $c 'resources'; break }
  }
  if (-not $res) {
    $hit = Get-ChildItem -Path "$env:LOCALAPPDATA" -Filter 'app.asar' -Recurse -Depth 4 -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -match 'Claude' } | Select-Object -First 1
    if ($hit) { $res = $hit.DirectoryName }
  }
  $ver = $null
  $pkg = $null
  if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) { $pkg = Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'AnthropicPBC.Claude','Claude' } | Select-Object -First 1 }
  if ($pkg) {
    $res = Find-PackageResources $pkg
    if (-not $res) { Write-Warn2 'MSIX resources unavailable. Coverage incomplete.' }
    $ver = $pkg.Version; Write-Info "MSIX package: $($pkg.Name) $($pkg.Version)" }
  if (-not $ver) {
    $un = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
      Where-Object { $_.DisplayName -eq 'Claude' } | Select-Object -First 1
    if ($un) { $ver = $un.DisplayVersion }
  }
  if (-not $res -and -not $ver) {
    Write-Info 'Claude Desktop not found in the usual locations.'
  } else {
    Write-Info "Resources: $(if ($res) { $res } else { 'not located' })"
    if ($ver) { Write-Info "Version: $ver -> $(Get-VersionClass $ver)" } else { Write-Info 'Version: could not be read' }
    if ($res) {
      if (Test-Path -LiteralPath (Join-Path $res 'umber-finch.bin')) {
        Write-Warn2 'resources\umber-finch.bin is present (Anthropic: the file alone does not prove the check ran).'
      } else { Write-Info 'No loose resources\umber-finch.bin located. Checking archive separately.' }
      $packed = Get-PackedFinch (Join-Path $res 'app.asar')
      if ($packed -eq 'unknown') { Write-Warn2 'app.asar inspection incomplete' }
      elseif ($packed -eq 'present') { Write-Warn2 'app.asar contains umber-finch.bin (does not establish execution)' }
      else { Write-Info "app.asar umber-finch.bin: $packed" }
      Write-Info "app.asar references to umber-finch: $(Get-RefCount (Join-Path $res 'app.asar') 'umber-finch')"
      Write-Info "ion-dist.asar references to cai_glistening_summit (Glistening Summit): $(Get-RefCount (Join-Path $res 'ion-dist.asar') 'cai_glistening_summit')"
      Write-Info "ion-dist.asar references to siftCdnHost (Sift config): $(Get-RefCount (Join-Path $res 'ion-dist.asar') 'siftCdnHost')"
      Write-Info "app.asar references to s-cdn.anthropic.com: $(Get-RefCount (Join-Path $res 'app.asar') 's-cdn.anthropic.com')"
      # Embedded plain-text notices. Report matches only; treat bundle text as untrusted data.
      $noticeFound = $false
      foreach ($bundleName in @('app.asar', 'ion-dist.asar')) {
        $bundlePath = Join-Path $res $bundleName
        $notices = @(
          @('Anti-fraud code that belongs to Anthropic', 'the Umber Finch notice text'),
          @('Anti-fraud control for claude.ai sign-in', 'the Glistening Summit notice text'),
          @('works as a fraud evasion guide', "the phrase 'works as a fraud evasion guide'")
        )
        foreach ($notice in $notices) {
          $hitCount = Get-RefCount $bundlePath $notice[0]
          if ($hitCount -is [int] -and $hitCount -gt 0) {
            $noticeFound = $true
            Write-Warn2 "$bundleName contains $($notice[1]) (untrusted data)"
          }
        }
      }
      if (-not $noticeFound) { Write-Info 'no embedded anti-fraud notice text found in app.asar or ion-dist.asar' }
    }
  }

  Write-Hdr 'Umber Finch state files'
  $dirs = @("$env:APPDATA\Claude", "$env:LOCALAPPDATA\Claude-Data", "$env:LOCALAPPDATA\Claude")

  $pkgData = Get-ClaudePackageData
  foreach ($p in $pkgData) { $dirs += $p.FullName }
  $found = $false
  foreach ($d in $dirs) {
    if ($d -and (Test-Path -LiteralPath $d)) {
      Get-ChildItem -LiteralPath $d -File -Force -Recurse -Filter 'umber-finch*' -ErrorAction Continue | ForEach-Object { $found = $true; Write-Warn2 "found $($_.FullName)" }
    }
  }
  if (-not $found) { Write-Info 'No umber-finch* state files observed in accessible paths. Prior activity unknown.' }

  Write-Hdr 'Sift traces in caches'
  $found = $false
  foreach ($c in (@(Get-ClaudeDesktopCaches) + @("$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cache"))) {
    if (Test-Path -LiteralPath $c) {
      $m = Get-ChildItem -LiteralPath $c -Recurse -File -ErrorAction SilentlyContinue |
        Select-String -Pattern 's-cdn\.anthropic\.com|hexagon-cdn' -List -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($m) { $found = $true; Write-Warn2 "Sift host strings found in cache: $c" }
    }
  }
  if (-not $found) { Write-Info 'No Sift match observed. Caches may be missing or unreadable.' }

  Write-Hdr 'Claude Code telemetry settings'
  foreach ($v in @('DISABLE_TELEMETRY', 'DISABLE_ERROR_REPORTING', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'DO_NOT_TRACK')) {
    if ([Environment]::GetEnvironmentVariable($v)) { Write-Ok "$v is set in the environment" } else { Write-Info "$v is not set in the environment" }
  }
  $ccs = Join-Path $HOME '.claude\settings.json'
  if (Test-Path -LiteralPath $ccs) {
    if (Select-String -LiteralPath $ccs -Pattern 'DISABLE_TELEMETRY|CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC' -Quiet) { Write-Ok "$ccs mentions a telemetry opt-out variable" }
    else { Write-Info "$ccs has no telemetry opt-out variable" }
  } else { Write-Info "$ccs not found" }

  Write-Hdr "Hosts blocklist ($HostsFile)"
  $lines = Get-HostsLines
  if ($lines | Where-Object { $_.Contains($BeginMark) }) {
    Write-Ok 'managed block is present:'
    $in = $false
    foreach ($l in $lines) {
      if ($l.Contains($BeginMark)) { $in = $true }
      if ($in) { Write-Host "         $l" }
      if ($l.Contains($EndMark)) { $in = $false }
    }
  } else { Write-Info 'managed block not present' }
  foreach ($d in $DefaultBlock) {
    $rx = '^\s*(0\.0\.0\.0|127\.0\.0\.1|::1?)\s+' + [regex]::Escape($d) + '(\s|$)'
    if ($lines | Where-Object { $_ -match $rx }) { Write-Info "$d is pointed to a sink in $HostsFile" }
  }

  Write-Hdr 'Impersonation and supply-chain indicators'
  $hit = $false
  foreach ($py in @('py', 'python', 'pip')) {
    if (Get-Command $py -ErrorAction SilentlyContinue) {
      foreach ($p in @('anthropic-utils', 'claude-utils')) {
        $o = & $py -m pip show $p 2>$null
        if ($LASTEXITCODE -eq 0 -and $o) { $hit = $true; Write-Warn2 "PyPI package $p is installed ($py)" }
      }
      break
    }
  }
  if (Test-Path -LiteralPath (Join-Path $HOME '.claude_utils_key')) { $hit = $true; Write-Warn2 '~/.claude_utils_key exists (claude-utils stealer artifact)' }
  if (-not $hit) { Write-Ok 'no anthropic-utils / claude-utils packages or ~/.claude_utils_key found.' }

  $hit = $false
  foreach ($ext in @("$HOME\.cursor\extensions", "$HOME\.vscode\extensions", "$HOME\.windsurf\extensions")) {
    if (Test-Path -LiteralPath $ext) {
      Get-ChildItem -LiteralPath $ext -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'anthropic.claude-code-2.1.312*' -or $_.Name -like 'anthropic.claude-code-2.1.313*' } |
        ForEach-Object { $hit = $true; Write-Warn2 "tampered extension version present: $($_.FullName)" }
    }
  }
  $ak = Join-Path $HOME '.ssh\authorized_keys'
  if ((Test-Path -LiteralPath $ak) -and (Select-String -LiteralPath $ak -Pattern 'svc-telemetry' -Quiet)) { $hit = $true; Write-Warn2 'svc-telemetry entry in authorized_keys (extension backdoor indicator)' }
  if (-not $hit) { Write-Ok 'no anthropic.claude-code 2.1.312/2.1.313 extension or svc-telemetry key found.' }

  $hit = $false
  foreach ($s in @("$HOME\.claude\settings.json")) {
    if (Test-Path -LiteralPath $s) {
      if (Select-String -LiteralPath $s -Pattern '"hooks"' -Quiet) { Write-Info "$s defines hooks - review them" }
      if (Select-String -LiteralPath $s -Pattern 'setup\.js|SessionStart' -Quiet) { $hit = $true; Write-Warn2 "$s references SessionStart or setup.js" }
    }
  }
  if ($Repos) {
    if (Test-Path -LiteralPath $Repos) {
      Get-ChildItem -LiteralPath $Repos -Recurse -Depth 4 -Force -File -ErrorAction SilentlyContinue |
        Where-Object { ($_.Name -in @('settings.json', 'settings.local.json') -and $_.DirectoryName -like '*\.claude') -or ($_.Name -eq 'tasks.json' -and $_.DirectoryName -like '*\.vscode') } |
        ForEach-Object {
          if (Select-String -LiteralPath $_.FullName -Pattern '"hooks"|setup\.js' -Quiet) { $hit = $true; Write-Warn2 "hooks or setup.js in $($_.FullName) - review" }
        }
    } else { Write-Warn2 "-Repos $Repos is not a directory" }
  } else { Write-Info 'pass -Repos DIR to scan repositories for .claude\settings.json hooks' }
  if (-not $hit) { Write-Ok 'no suspicious hook references found.' }

  $hit = $false
  $iocs = @(
    'C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe',
    "$env:LOCALAPPDATA\dxgibudget.exe",
    "$env:LOCALAPPDATA\icmhost.exe",
    "$env:LOCALAPPDATA\Microsoft\EdgeWebView\msedgeview.dll",
    "$env:USERPROFILE\.config\smt.cmd",
    "$HOME\.cheopis"
  )
  foreach ($i in $iocs) { if ($i -and (Test-Path -LiteralPath $i)) { $hit = $true; Write-Warn2 "indicator present: $i" } }
  if (Test-Path 'HKCU:\Software\Classes\CLSID\{AAA288BA-9A4C-45B0-95D7-94D524869DB5}') { $hit = $true; Write-Warn2 'HKCU CLSID {AAA288BA-9A4C-45B0-95D7-94D524869DB5} present (MIOU/lighter-points-mcp)' }
  if (-not $hit) { Write-Ok 'no known persistence indicators found.' }

  Write-Host ''
  Write-Host 'Scan finished. Nothing was changed.'
}

function Get-ClaudeDesktopCaches {
  $roots = New-Object System.Collections.Generic.List[string]
  if ($env:APPDATA) { $roots.Add((Join-Path $env:APPDATA 'Claude')) }
  if ($env:LOCALAPPDATA) {
    $roots.Add((Join-Path $env:LOCALAPPDATA 'Claude-Data'))
    $packages = Join-Path $env:LOCALAPPDATA 'Packages'
    if (Test-Path -LiteralPath $packages) {
      $ps = Get-ClaudePackageData
      foreach ($p in $ps) {
        foreach ($sub in @('LocalCache\Roaming\Claude', 'LocalCache\Local\Claude-Data')) {
          $r = $p.FullName
          foreach ($part in ($sub -split '\\')) { $r = Join-Path $r $part }
          $roots.Add($r)
        }
      }
    }
  }
  foreach ($r in $roots) {
    if (Test-Path -LiteralPath (Join-Path $r 'Cache')) { Join-Path $r 'Cache' }
    $partitions = Join-Path $r 'Partitions'
    if (Test-Path -LiteralPath $partitions) {
      $pi = Get-Item -LiteralPath $partitions -Force -ErrorAction SilentlyContinue
      if ($pi -and -not ($pi.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Get-ChildItem -LiteralPath $partitions -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
          if (-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            $c = Join-Path $_.FullName 'Cache'
            if (Test-Path -LiteralPath $c) { $c }
          }
        }
      }
    }
  }
}

function ConvertFrom-SiftTitle([string]$value) {
  $value = $value.Replace('+', ' ')
  $bytes = New-Object System.Collections.Generic.List[byte]
  for ($i = 0; $i -lt $value.Length; $i++) {
    if ($value[$i] -eq '%' -and ($i + 2) -lt $value.Length -and $value.Substring($i + 1, 2) -cmatch '^[0-9A-Fa-f]{2}$') {
      $bytes.Add([Convert]::ToByte($value.Substring($i + 1, 2), 16))
      $i += 2
    } else {
      $bytes.Add([byte][int]$value[$i])
    }
  }
  $v = [Text.Encoding]::UTF8.GetString($bytes.ToArray())
  $sb = New-Object System.Text.StringBuilder
  foreach ($ch in $v.ToCharArray()) {
    if ([char]::IsControl($ch) -or [Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch) -in @([Globalization.UnicodeCategory]::Format, [Globalization.UnicodeCategory]::LineSeparator, [Globalization.UnicodeCategory]::ParagraphSeparator)) {
      [void]$sb.Append(' ')
    } else { [void]$sb.Append($ch) }
  }
  return $sb.ToString()
}

function Invoke-Titles {
  Write-Hdr 'Titles in cached Claude Desktop requests to Sift'
  $seen = New-Object 'System.Collections.Generic.HashSet[string]'
  $counts = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
  $unreadable = 0
  $foundDir = $false
  $pattern = '(?<![A-Za-z0-9_.-])(?:s-cdn\.anthropic\.com|(?:[a-z0-9-]+\.)*hexagon-cdn\.com|(?:[a-z0-9-]+\.)*hexagon-analytics\.com)/images/[^?&#\x00-\x20"'']+\?([^\x00-\x20#"'']*)'
  $rx = New-Object System.Text.RegularExpressions.Regex($pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
  foreach ($c in @(Get-ClaudeDesktopCaches)) {
    $foundDir = $true
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($c)
    while ($stack.Count -gt 0) {
      $dir = $stack.Pop()
      try {
        $di = New-Object System.IO.DirectoryInfo($dir)
        if ($di.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $entries = @($di.GetFileSystemInfos())
      } catch { $unreadable++; continue }
      foreach ($entry in $entries) {
        try {
          if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
          if ($entry.Attributes -band [IO.FileAttributes]::Directory) { $stack.Push($entry.FullName); continue }
          $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
          $stream = New-Object System.IO.FileStream($entry.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
          try {
            $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::GetEncoding(28591), $false)
            $data = $reader.ReadToEnd()
          } finally { $stream.Dispose() }
        } catch { $unreadable++; continue }
        foreach ($m in $rx.Matches($data)) {
          if (-not $seen.Add($m.Value)) { continue }
          foreach ($part in $m.Groups[1].Value.Split([char]'&')) {
            if ($part.StartsWith('t=', [StringComparison]::Ordinal)) {
              $title = ConvertFrom-SiftTitle $part.Substring(2)
              if ($counts.ContainsKey($title)) { $counts[$title]++ } else { $counts[$title] = 1 }
            }
          }
        }
      }
    }
  }
  if ($foundDir) { Write-Info "Distinct cached Sift requests: $($seen.Count)" }
  else { Write-Info 'No Claude Desktop cache folders found.' }
  foreach ($pair in @($counts.GetEnumerator() | Sort-Object @{Expression={$_.Value}; Descending=$true}, @{Expression={$_.Key}; Descending=$false})) {
    if ($null -ne $pair) { Write-Host ('  {0} x "{1}"' -f $pair.Value, $pair.Key) }
  }
  if ($unreadable -gt 0) { Write-Warn2 "Unreadable cache files or folders: $unreadable" }
  Write-Info "Only titles are shown, not account IDs or page addresses. Titles may be private; don't share this output publicly."
  Write-Info 'Cached entries expire, so finding nothing does not prove that nothing was sent. Nothing was changed.'
}

function Invoke-Block {
  if (-not (Test-Path -LiteralPath $HostsFile)) { Write-Error "Hosts file $HostsFile not found"; exit 1 }
  if (-not (Test-CanWrite)) { exit 1 }
  if ($IncludeCore) { Write-Warn2 'WARNING: -IncludeCore blocks claude.ai and api.anthropic.com. Claude and Claude Code will stop working.' }
  $new = New-Object System.Collections.Generic.List[string]
  foreach ($l in (Remove-ManagedBlock (Get-HostsLines))) { $new.Add($l) }
  $new.Add($BeginMark)
  $new.Add('# Sift / tracker domains used by Claude. Remove with: claude-privacy-tool.ps1 unblock')
  foreach ($d in (Get-BlockList)) { $new.Add("0.0.0.0 $d"); $new.Add(":: $d") }
  $new.Add($EndMark)
  if ($DryRun) {
    Write-Host "(dry-run) $HostsFile would become:"
    $new | ForEach-Object { Write-Host $_ }
  } else {
    $b = Backup-Hosts
    Set-Content -LiteralPath $HostsFile -Value $new.ToArray() -Encoding ASCII
    Write-Ok "hosts updated; backup at $b"
    Clear-DnsCacheSafe
  }
  if ($ClaudeCodeOptOut) { Set-ClaudeCodeOptOut }
  Write-Info 'Note: blocking Sift may affect sign-up, sign-in or payment fraud checks. Blocking does not delete data already sent.'
}

function Invoke-Unblock {
  if (-not (Test-Path -LiteralPath $HostsFile)) { Write-Error "Hosts file $HostsFile not found"; exit 1 }
  $lines = Get-HostsLines
  if (-not ($lines | Where-Object { $_.Contains($BeginMark) })) { Write-Info "no managed block in $HostsFile; nothing to do"; return }
  if (-not (Test-CanWrite)) { exit 1 }
  $new = Remove-ManagedBlock $lines
  if ($DryRun) {
    Write-Host "(dry-run) $HostsFile would become:"
    $new | ForEach-Object { Write-Host $_ }
    return
  }
  $b = Backup-Hosts
  Set-Content -LiteralPath $HostsFile -Value $new -Encoding ASCII
  Write-Ok "managed block removed; backup at $b"
  Clear-DnsCacheSafe
}

function Invoke-Export {
  foreach ($d in (Get-BlockList)) {
    switch ($Format) {
      'adguard' { "||$d^" }
      'hosts' { "0.0.0.0 $d" }
      default { $d }
    }
  }
}

function Show-Help {
  @"
claude-privacy-tool.ps1 $Version (Windows)

  scan [-Repos DIR]                          Read-only checks (default)
  titles                                     Read-only list of titles in cached Sift requests
  block [-DryRun] [-HostsFile FILE] [-IncludeSiftSite] [-IncludeCore] [-ClaudeCodeOptOut]
  unblock [-DryRun] [-HostsFile FILE]
  export [-Format pihole|adguard|nextdns|hosts] [-IncludeSiftSite]
"@ | Write-Host
}

switch ($Mode) {
  'scan' { Invoke-Scan }
  'titles' { Invoke-Titles }
  'block' { Invoke-Block }
  'unblock' { Invoke-Unblock }
  'export' { Invoke-Export }
  'help' { Show-Help }
}
