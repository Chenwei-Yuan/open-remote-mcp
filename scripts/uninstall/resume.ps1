#requires -Version 5.1
# Open Remote MCP - resume after an emergency stop (administrator).
# Removes <InstallDir>\state\STOP, re-enables the scheduled task and the restricted account, starts the runner.
param(
  [string]$InstallDir = 'C:\ProgramData\OpenRemoteMCP',
  [string]$TaskName = 'OpenRemoteMCP-Runner',
  [string]$Account = ''
)
$ErrorActionPreference = 'Stop'
$Base = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$StateDir = Join-Path $Base 'state'
$StopFile = Join-Path $StateDir 'STOP'
$CfgPath = Join-Path $StateDir 'runner.config.json'
if ([string]::IsNullOrWhiteSpace($Account) -and (Test-Path -LiteralPath $CfgPath)) {
  try { $Account = [string]([IO.File]::ReadAllText($CfgPath) | ConvertFrom-Json).account } catch {}
}
if ([string]::IsNullOrWhiteSpace($Account)) { $Account = 'OpenRemoteMCPAgent' }

$ident = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]::new($ident)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Output '{"ok":false,"error":"ADMIN_REQUIRED"}'; exit 2 }

$ok = $true
try {
  if (Test-Path -LiteralPath $StopFile) { Remove-Item -LiteralPath $StopFile -Force }
  Enable-LocalUser -Name $Account
  Enable-ScheduledTask -TaskName $TaskName | Out-Null
  Start-ScheduledTask -TaskName $TaskName
} catch { $ok = $false }
Start-Sleep -Seconds 4
$st = $null
try { $st = [IO.File]::ReadAllText((Join-Path $StateDir 'runner.status.json')).Trim() } catch {}
$ev = [ordered]@{
  at_utc = [DateTime]::UtcNow.ToString('o')
  action = 'resume'
  install_dir = $Base
  stop_file_present = (Test-Path -LiteralPath $StopFile)
  runner_status = $st
  ok = [bool]($ok -and -not (Test-Path -LiteralPath $StopFile) -and ($st -match '"state"\s*:\s*"running"'))
}
Write-Output ($ev | ConvertTo-Json -Depth 5 -Compress)
if ($ev.ok) { exit 0 } else { exit 1 }