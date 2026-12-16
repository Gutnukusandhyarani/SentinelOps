[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [datetime]$StartTime,

    [Parameter(Mandatory = $true)]
    [datetime]$EndTime,

    [string]$OutputDirectory = ".\NVR-SentinelOps-System-Export",

    [string]$SourceDevice = "NVR",

    [string]$DestinationDevice = "Sandhya"
)

$ErrorActionPreference = "Stop"

if ($EndTime -le $StartTime) {
    throw "EndTime must be later than StartTime."
}

$eventIds = @(41, 6005, 6006, 7040, 7045)
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null

$eventsPath = Join-Path $resolvedOutput "events.jsonl"
$alertsPath = Join-Path $resolvedOutput "alerts.json"
$manifestPath = Join-Path $resolvedOutput "manifest.json"

# Query only the local Windows System channel. This script does not clear,
# modify, or subscribe to the source event log.
try {
    $windowsEvents = @(
        Get-WinEvent -FilterHashtable @{
            LogName = "System"
            Id = $eventIds
            StartTime = $StartTime
            EndTime = $EndTime
        } -ErrorAction Stop | Sort-Object TimeCreated, RecordId
    )
} catch {
    if ($_.Exception.Message -match "No events were found") {
        $windowsEvents = @()
    } else {
        throw "Could not read the NVR System event log: $($_.Exception.Message)"
    }
}

$writer = [System.IO.StreamWriter]::new(
    $eventsPath,
    $false,
    [System.Text.UTF8Encoding]::new($false)
)

try {
    foreach ($event in $windowsEvents) {
        $eventData = @{}
        try {
            [xml]$xml = $event.ToXml()
            foreach ($item in $xml.Event.EventData.Data) {
                if ($item.Name) {
                    $eventData[[string]$item.Name] = [string]$item.'#text'
                }
            }
        } catch {
            # Preserve the event even if optional EventData parsing fails.
        }

        $timestamp = $event.TimeCreated.ToString("o")
        $recordId = [string]$event.RecordId
        $eventId = [string]$event.Id
        $severity = switch ($event.Id) {
            41    { "high" }
            7045  { "high" }
            7040  { "medium" }
            default { "low" }
        }

        $raw = [ordered]@{
            Channel = "System"
            EventID = $eventId
            Computer = [string]$event.MachineName
            Provider = [string]$event.ProviderName
            RecordId = $recordId
            TimeCreated = $timestamp
            EventData = $eventData
            Message = [string]$event.Message
        }

        $record = [ordered]@{
            id = "${SourceDevice}:System:$recordId"
            timestamp = $timestamp
            host = $SourceDevice
            source = "Windows System"
            product = "windows"
            category = "system"
            action = "event"
            outcome = "unknown"
            severity = $severity
            message = [string]$event.Message
            source_ip = ""
            user = ""
            process = ""
            event_id = $eventId
            raw_json = $raw
        }

        $writer.WriteLine(($record | ConvertTo-Json -Depth 10 -Compress))
    }
} finally {
    $writer.Dispose()
}

# The migration utility accepts an alerts array. This event-log export does
# not invent alerts or rerun detections against historical records.
Set-Content -Path $alertsPath -Value "[]" -Encoding UTF8

$firstTimestamp = $null
$lastTimestamp = $null
if ($windowsEvents.Count -gt 0) {
    $firstTimestamp = $windowsEvents[0].TimeCreated.ToString("o")
    $lastTimestamp = $windowsEvents[$windowsEvents.Count - 1].TimeCreated.ToString("o")
}

$manifest = [ordered]@{
    export_name = "SentinelOps NVR Windows System event-log export"
    exported_at = [DateTime]::UtcNow.ToString("o")
    source = "Windows System event log"
    source_device = $SourceDevice
    intended_destination_device = $DestinationDevice
    channel = "System"
    event_ids = $eventIds
    start_time = $StartTime.ToString("o")
    end_time = $EndTime.ToString("o")
    event_count = $windowsEvents.Count
    alert_count = 0
    first_event_timestamp = $firstTimestamp
    last_event_timestamp = $lastTimestamp
    note = "Read-only export. No detections were rerun and no source event-log records were changed."
}

$manifest | ConvertTo-Json -Depth 6 | Set-Content -Path $manifestPath -Encoding UTF8

Get-FileHash -Path $manifestPath, $eventsPath, $alertsPath -Algorithm SHA256 |
    Select-Object Path, Hash |
    Format-Table -AutoSize

Write-Host ""
Write-Host "Export complete."
Write-Host "Source device: $SourceDevice"
Write-Host "Destination device: $DestinationDevice"
Write-Host "Events exported: $($windowsEvents.Count)"
Write-Host "Output folder: $resolvedOutput"
