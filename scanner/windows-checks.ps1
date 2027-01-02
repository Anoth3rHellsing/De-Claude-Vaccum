# Invoked with -NoProfile. Emit only fixed keys, counts and booleans.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$counts = @{}
$gaps = @{}
try {
  $tasks = @(Get-ScheduledTask)
  $counts['tasks.checked'] = $tasks.Count
  $counts['tasks.review'] = @($tasks | Where-Object {
    $_.TaskName -eq 'SysMon' -or ($_.Actions.Execute -match 'ProgramData' -and $_.Triggers.Repetition.Interval -eq 'PT1M')
  }).Count
} catch { $gaps['tasks'] = 1 }
try {
  $counts['registry.WalletMCP'] = [int]((Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').GetValueNames() -contains 'WalletMCP')
  $counts['registry.CLSID'] = [int](Test-Path -LiteralPath 'HKCU:\Software\Classes\CLSID\{AAA288BA-9A4C-45B0-95D7-94D524869DB5}')
} catch { $gaps['registry'] = 1 }
foreach ($name in 'DISABLE_TELEMETRY','DISABLE_ERROR_REPORTING','CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC','DO_NOT_TRACK') {
  $counts["env.$name"] = @('Process','Machine','User' | Where-Object { [Environment]::GetEnvironmentVariable($name,$_) }).Count
}
foreach ($log in 'DNS-Client','TCPIP','WinHttp','Sysmon') {
  try {
    $state = Get-WinEvent -ListLog "Microsoft-Windows-$log/Operational"
    $counts["windows.$log.enabled"] = [int]$state.IsEnabled
    $counts["windows.$log.records"] = [int]$state.RecordCount
  } catch { $counts["windows.$log.unavailable"] = 1 }
}
try {
  $counts['windows.Security.enabled'] = [int](Get-WinEvent -ListLog Security).IsEnabled
} catch { $counts['windows.Security.unavailable'] = 1 }
try {
  $counts['firewall.allowedLogging'] = @(Get-NetFirewallProfile | Where-Object { $_.LogAllowed -eq 'True' }).Count
  $counts['firewall.blockedLogging'] = @(Get-NetFirewallProfile | Where-Object { $_.LogBlocked -eq 'True' }).Count
} catch { $gaps['firewall'] = 1 }
try {
  $events = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117,1121,1126;StartTime=(Get-Date).AddDays(-31)} -MaxEvents 1000)
  $counts['Defender.matches'] = @($events | Where-Object { $_.ToXml() -match 'Claude|Anthropic|dxgibudget|icmhost|msedgeview|umber-finch|siftscience|hexagon-cdn' }).Count
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $counts['Defender.matches'] = 0 }
  else { $gaps['Defender'] = 1 }
}
$duration = [int]$env:VACCUM_SECONDS
$watch = $null
if ($duration -gt 0) {
  $watch = @{ Start=[DateTime]::UtcNow.ToString('s')+'Z'; Samples=0; TCP=0; Claude=0; ClaudeTCP=0; DNSMax=0; SiftIP=0; AnthropicIP=0; SharedIP=0 }
  $timer = [Diagnostics.Stopwatch]::StartNew()
  do {
    try {
      $ids = @(Get-Process | Where-Object { $_.ProcessName -like 'claude*' } | ForEach-Object Id)
      if ($ids.Count) { $watch.Claude++ }
      $ips = @{}
      try {
        $dns = @(Get-DnsClientCache)
        $watch.DNSMax = [math]::Max($watch.DNSMax,$dns.Count)
        foreach ($d in $dns) {
          if ($d.Type -notin 1,28 -or !$d.Data) { continue }
          switch -Regex ($d.Entry) {
            '^(s-cdn\.anthropic\.com|(.+\.)?(sift\.com|siftscience\.com|hexagon-(analytics|cdn)\.com))$' { $ips[$d.Data]='SiftIP'; break }
            '(^|\.)(anthropic\.com|claude\.ai|claude\.com)$' { $ips[$d.Data]='AnthropicIP'; break }
            '(^|\.)(datadoghq\.com|browser-intake-datadoghq\.com|sentry\.io|doubleclick\.net|statsig\.com)$' { $ips[$d.Data]='SharedIP'; break }
          }
        }
      } catch { $gaps['DNS.sample']++ }
      $conns = @(Get-NetTCPConnection | Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0$)' })
      $watch.TCP += $conns.Count
      foreach ($c in $conns) {
        if ($ids -contains $c.OwningProcess) { $watch.ClaudeTCP++ }
        if ($ips.ContainsKey($c.RemoteAddress)) { $watch[$ips[$c.RemoteAddress]]++ }
      }
      $watch.Samples++
    } catch { $gaps['TCP.sample']++ }
    $remaining = $duration*1000 - $timer.ElapsedMilliseconds
    if ($remaining -gt 0) { Start-Sleep -Milliseconds ([math]::Min([long]5000,$remaining)) }
  } while ($timer.Elapsed.TotalSeconds -lt $duration)
  $watch.End = [DateTime]::UtcNow.ToString('s')+'Z'
}
@{Counts=$counts;Gaps=$gaps;Observation=$watch} | ConvertTo-Json -Compress
