# Optional, per-user Windows background task. No administrator password is stored.
param([ValidateSet('Setup','Start','Status','Stop','Remove')][string]$Action='Status')
$ErrorActionPreference = 'Stop'
$Python = Join-Path $PSScriptRoot 'venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $Python)) {
    $Python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
}
$Agent = Join-Path $PSScriptRoot 'private_agent.py'
$Account = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$Name = "Web Log Analyzer - Private Agent - $($Account.User.Value)"
switch ($Action) {
    'Setup' {
        & $Python $Agent setup
        if ($LASTEXITCODE) { throw 'Setup did not complete.' }
    }
    'Start' {
        if (-not (Test-Path -LiteralPath "$HOME\.web-log-analyzer\source")) { throw 'Run Setup first.' }
        if (-not (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue)) {
            $Job = New-ScheduledTaskAction -Execute $Python -Argument ('"' + $Agent + '" run') -WorkingDirectory $PSScriptRoot
            $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $Account.Name
            $Principal = New-ScheduledTaskPrincipal -UserId $Account.Name -LogonType Interactive -RunLevel Limited
            $Settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            Register-ScheduledTask -TaskName $Name -Action $Job -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null
        }
        Start-ScheduledTask -TaskName $Name
    }
    'Status' { Get-ScheduledTask -TaskName $Name | Select-Object TaskName,State }
    'Stop' { Stop-ScheduledTask -TaskName $Name }
    'Remove' {
        Stop-ScheduledTask -TaskName $Name
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false
    }
}
