<#
Install the CyberGuard agent on Windows (run in an Administrator PowerShell):
  powershell -ExecutionPolicy Bypass -File .\install\install-windows.ps1 -Server https://your-cyberguard -Token cge_...
The agent runs at startup as SYSTEM (a scheduled task), which can read the
Security event log. Requires Python 3.9+ installed for all users.
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Token = $env:CYBERGUARD_ENROLL_TOKEN,
    [string]$Python = "",
    [switch]$Force
)
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in an Administrator PowerShell."
}
if (-not $Token) { throw "-Token is required (or set CYBERGUARD_ENROLL_TOKEN)." }

# Find Python 3.9+ and its full path (the task runs as SYSTEM without a user PATH).
if (-not $Python) {
    $candidates = @()
    if (Get-Command py -ErrorAction SilentlyContinue) { $candidates += , @("py", "-3") }
    if (Get-Command python -ErrorAction SilentlyContinue) { $candidates += , @("python") }
    foreach ($c in $candidates) {
        $exe = $c[0]; $pre = @($c | Select-Object -Skip 1)
        $out = & $exe @pre -c "import sys; print(sys.executable if sys.version_info >= (3, 9) else '')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) { $Python = $out.Trim(); break }
    }
}
if (-not $Python -or -not (Test-Path $Python)) { throw "Python 3.9+ not found. Install it from python.org (for all users) or pass -Python C:\Path\python.exe." }
if ($Python -like "*\AppData\*") {
    Write-Warning "Python is installed for one user only ($Python). It usually works, but installing Python for all users is more reliable for a SYSTEM service."
}

$Here = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $Here "cyberguard_agent\__main__.py"))) { throw "Run this from the agent folder of the CyberGuard repository." }
$Install = Join-Path $env:ProgramFiles "CyberGuardAgent"
$State = Join-Path $env:ProgramData "CyberGuardAgent"
$TaskName = "CyberGuard Agent"

if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $Install | Out-Null
if (Test-Path (Join-Path $Install "cyberguard_agent")) { Remove-Item -Recurse -Force (Join-Path $Install "cyberguard_agent") }
Copy-Item -Recurse (Join-Path $Here "cyberguard_agent") $Install
Get-ChildItem -Path $Install -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force

# State directory (holds the device credential): SYSTEM and Administrators only.
New-Item -ItemType Directory -Force -Path $State | Out-Null
& icacls $State /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $State." }

Write-Host "Enrolling with $Server ..."
$env:CYBERGUARD_ENROLL_TOKEN = $Token
Push-Location $Install
try {
    $enrollArgs = @("-m", "cyberguard_agent", "--state-dir", $State, "enroll", "--server", $Server)
    if ($Force) { $enrollArgs += "--force" }
    & $Python @enrollArgs
    if ($LASTEXITCODE -ne 0) { throw "Enrolment failed (see the message above)." }
} finally {
    Pop-Location
    Remove-Item Env:\CYBERGUARD_ENROLL_TOKEN -ErrorAction SilentlyContinue
}

$action = New-ScheduledTaskAction -Execute $Python -Argument "-m cyberguard_agent --state-dir `"$State`" run" -WorkingDirectory $Install
$trigger = New-ScheduledTaskTrigger -AtStartup
$taskPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings `
    -Description "CyberGuard endpoint monitoring agent (monitoring only)" -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 5
$info = Get-ScheduledTask -TaskName $TaskName
Write-Host "Installed. Task state: $($info.State). Log file: $State\agent.log"
