# Remove the CyberGuard agent (Administrator PowerShell). Also revoke the device in CyberGuard (Endpoints).
$ErrorActionPreference = "Stop"
$TaskName = "CyberGuard Agent"
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
    Where-Object { $_.CommandLine -like "*cyberguard_agent*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles "CyberGuardAgent") -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramData "CyberGuardAgent") -ErrorAction SilentlyContinue
Write-Host "Agent removed. Revoke the device under Endpoints in CyberGuard if you have not already."
