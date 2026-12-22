#requires -Version 5.1
# Open Remote MCP - emergency stop (administrator; one-time UAC or elevated PowerShell).
# Steps: 1) write <InstallDir>\state\STOP (the runner notices within ~0.4-1 s, kills the agent and exits);
#        2) kill any leftover agent node.exe running as the restricted account;
#        3) disable the scheduled task and the restricted account (no auto-restart, incl. after reboot);
#        4) write evidence to <InstallDir>\state\emergency_stop.json.
# This script never deletes user data or the device identity. Use resume.ps1 to undo, uninstall-device.ps1 to remove.
param(
  [string]$InstallDir = 'C:\ProgramData\OpenRemoteMCP',
  [string]$TaskName = 'OpenRemoteMCP-Runner',
  [string]$Account = ''
)
$ErrorActionPreference = 'Stop'
$Base = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$StateDir = Join-Path $Base 'state'
$LogDir = Join-Path $Base 'logs'
$StopFile = Join-Path $StateDir 'STOP'
$CfgPath = Join-Path $StateDir 'runner.config.json'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
if ([string]::IsNullOrWhiteSpace($Account) -and (Test-Path -LiteralPath $CfgPath)) {
  try { $Account = [string]([IO.File]::ReadAllText($CfgPath) | ConvertFrom-Json).account } catch {}
}
if ([string]::IsNullOrWhiteSpace($Account)) { $Account = 'OpenRemoteMCPAgent' }

$ident = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]::new($ident)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Output ('{"ok":false,"error":"ADMIN_REQUIRED","hint":"Run elevated, or as the install owner simply create the STOP file: ' + $StopFile + '"}')
  exit 2
}
if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Force -Path $StateDir | Out-Null }

[IO.File]::WriteAllText($StopFile, ([DateTime]::UtcNow.ToString('o') + "`n"), $utf8NoBom)
Start-Sleep -Seconds 3

$killed = @()
try {
  $procs = Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -like '*agent.mjs*' -and $_.CommandLine -like ('*' + $Base + '*')
  }
  foreach ($proc in $procs) {
    $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
    if ($owner -and $owner.User -eq $Account) {
      & taskkill.exe /PID $proc.ProcessId /T /F | Out-Null
      $killed += $proc.ProcessId
    }
  }
} catch {}

$taskDisabled = $false
try { Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null; $taskDisabled = $true } catch {}
$accountDisabled = $false
try {
  $u = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
  if ($u -and $u.Enabled) { Disable-LocalUser -Name $Account -ErrorAction Stop }
  $u2 = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
  if ($u2) { $accountDisabled = -not [bool]$u2.Enabled }
} catch {}

$runnerStatus = $null
try { if (Test-Path -LiteralPath (Join-Path $StateDir 'runner.status.json')) { $runnerStatus = [IO.File]::ReadAllText((Join-Path $StateDir 'runner.status.json')).Trim() } } catch {}
$ev = [ordered]@{
  at_utc = [DateTime]::UtcNow.ToString('o')
  action = 'emergency_stop'
  install_dir = $Base
  stop_file = $StopFile
  stop_file_present = (Test-Path -LiteralPath $StopFile)
  killed_pids = $killed
  task_disabled = $taskDisabled
  account_disabled = $accountDisabled
  runner_status = $runnerStatus
  ok = $false
}
$ev.ok = [bool]($ev.stop_file_present -and $ev.task_disabled -and $ev.account_disabled)
[IO.File]::WriteAllText((Join-Path $StateDir 'emergency_stop.json'), (($ev | ConvertTo-Json -Depth 6) + "`n"), $utf8NoBom)
try { [IO.File]::AppendAllText((Join-Path $LogDir 'runner.log'), (($ev | ConvertTo-Json -Depth 6 -Compress) + "`n"), $utf8NoBom) } catch {}
Write-Output ($ev | ConvertTo-Json -Depth 6 -Compress)
if ($ev.ok) { exit 0 } else { exit 1 }