param(
  [int]$PollSeconds = 5,
  [string]$OutputPath = ".\data\windows-live-stream.jsonl"
)

# Read-only watcher for new Windows System and Security events.
$ErrorActionPreference = "Stop"
$securityIds = @(4624,4625,4688,4720,4728,4732,4756,1102,4697)
$systemIds = @(41, 6005, 6006, 7040, 7045)

$fullPath = [System.IO.Path]::GetFullPath($OutputPath)
$parent = Split-Path -Parent $fullPath
if ($parent -and !(Test-Path $parent)) {
  New-Item -ItemType Directory -Path $parent | Out-Null
}

$writer = [System.IO.StreamWriter]::new(
  $fullPath, $true, [System.Text.UTF8Encoding]::new($false)
)
$seen = [System.Collections.Generic.HashSet[string]]::new()
$lastCheck = Get-Date
$securityAvailable = $true

try {
  Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction Stop | Out-Null
} catch {
  $securityAvailable = $false
  Write-Warning "Security log is not readable by this account. Only System events will be collected. To include Security events, run this script in an elevated PowerShell session."
}

Write-Host "SentinelOps Windows live collector started."
Write-Host "Polling every $PollSeconds seconds. Output: $fullPath"
Write-Host "Watching System IDs: $($systemIds -join ', ')"
if ($securityAvailable) {
  Write-Host "Watching Security IDs: $($securityIds -join ', ')"
} else {
  Write-Host "Security channel: unavailable for this account."
}
Write-Host "Press Ctrl+C to stop. This collector does not change Windows settings."

try {
  while ($true) {
    $now = Get-Date
    foreach ($channel in @("System", "Security")) {
      if ($channel -eq "Security" -and !$securityAvailable) { continue }
      $ids = if ($channel -eq "System") { $systemIds } else { $securityIds }

      try {
        $events = Get-WinEvent -FilterHashtable @{
          LogName = $channel
          Id = $ids
          StartTime = $lastCheck.AddSeconds(-2)
          EndTime = $now
        } -ErrorAction Stop | Sort-Object TimeCreated, RecordId

        foreach ($event in $events) {
          $key = "$channel|$($event.RecordId)"
          if (!$seen.Add($key)) { continue }

          $data = @{}
          try {
            [xml]$xml = $event.ToXml()
            foreach ($item in $xml.Event.EventData.Data) {
              if ($item.Name) {
                $data[[string]$item.Name] = [string]$item.'#text'
              }
            }
          } catch { }

          $record = [ordered]@{
            TimeCreated = $event.TimeCreated.ToString("o")
            EventID = [string]$event.Id
            RecordId = [string]$event.RecordId
            Computer = [string]$event.MachineName
            Provider = [string]$event.ProviderName
            Channel = [string]$event.LogName
            Message = [string]$event.Message
            EventData = $data
          }

          $writer.WriteLine(($record | ConvertTo-Json -Depth 7 -Compress))
          $writer.Flush()
          Write-Host ("[LIVE] {0} {1} EventID={2}" -f $event.TimeCreated.ToString("o"), $channel, $event.Id)
        }
      } catch {
        $message = $_.Exception.Message
        if ($message -notmatch "No events were found") {
          Write-Warning "$channel log query: $message"
        }
      }
    }

    $lastCheck = $now
    Start-Sleep -Seconds ([Math]::Max(2, $PollSeconds))
  }
} finally {
  $writer.Dispose()
  Write-Host "SentinelOps Windows live collector stopped."
}
