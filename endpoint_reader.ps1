$ErrorActionPreference = 'Stop'
$items = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$output = @{}
foreach ($item in $items) {
    $name = $item.name
    try {
        $info = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($name)
        try { $enabled = $info.IsEnabled } finally { $info.Dispose() }
        if (-not $enabled) { $output[$name] = @{status='Disabled'}; continue }
        $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($name,'LogName','*')
        $query.ReverseDirection = $true
        $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        $latest = 0L
        try {
            $entry = $reader.ReadEvent()
            if ($entry) { $latest = $entry.RecordId; $entry.Dispose() }
        } finally { $reader.Dispose() }
        $events = [Collections.ArrayList]::new()
        $cursor = $item.cursor
        $state = 'Ready'
        if ($null -eq $cursor) { $state = 'Initialized' }
        elseif ($latest -lt $cursor) { $state = 'Gap' }
        elseif ($latest -gt $cursor) {
            $ids = ($item.ids | ForEach-Object { "EventID=$([int]$_)" }) -join ' or '
            $filter = "*[System[(EventRecordID > $([long]$cursor)) and (EventRecordID <= $latest) and ($ids)]]"
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($name,'LogName',$filter)
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            try {
                while ($entry = $reader.ReadEvent()) {
                    try {
                        $at = ([DateTimeOffset]$entry.TimeCreated).ToUnixTimeSeconds()
                        [void]$events.Add(@($entry.RecordId,$at,$entry.Id))
                        if ($events.Count -eq 200) { $latest = $entry.RecordId; $state='Backlog'; break }
                    } finally { $entry.Dispose() }
                }
            } finally { $reader.Dispose() }
        }
        $output[$name] = @{status=$state;cursor=$latest;events=$events}
    } catch {
        $output[$name] = @{status='Unavailable'}
    }
}
[Console]::Write((ConvertTo-Json -InputObject $output -Depth 6 -Compress))
