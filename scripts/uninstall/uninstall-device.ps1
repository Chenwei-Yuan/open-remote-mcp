#requires -Version 5.1
# Open Remote MCP - full uninstall of the local Windows device components (administrator; irreversible).
# Order: emergency stop -> remove scheduled task -> kill leftover agent -> disable (or delete) the restricted account
#        -> delete <InstallDir> (contains the DPAPI device identity cipher, version history, audit log).
# User files inside the authorized roots are NEVER touched. The relay is NOT modified: revoke the device on the
# relay separately (scripts/configure/relay-admin.mjs revoke-device --device-id <id> --revoke-agent).
# Without -Confirm the script only prints what it would do (exit 2).
param(
  [string]$InstallDir = 'C:\ProgramData\OpenRemoteMCP',
  [string]$TaskName = 'OpenRemoteMCP-Runner',
  [string]$Account = '',
  [switch]$DeleteAccount,
  [switch]$Confirm
)
$ErrorActionPreference = 'Stop'
$Base = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
$StateDir = Join-Path $Base 'state'
$CfgPath = Join-Path $StateDir 'runner.config.json'
if ([string]::IsNullOrWhiteSpace($Account) -and (Test-Path -LiteralPath $CfgPath)) {
  try { $Account = [string]([IO.File]::ReadAllText($CfgPath) | ConvertFrom-Json).account } catch {}
}
if ([string]::IsNullOrWhiteSpace($Account)) { $Account = 'OpenRemoteMCPAgent' }

$ident = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($ident)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Output '{"ok":false,"error":"ADMIN_REQUIRED"}'; exit 2
}
if (-not $Confirm) {
  $preview = [ordered]@{
    ok = $false; action = 'uninstall_preview'; install_dir = $Base; task_name = $TaskName; account = $Account
    would = @('stop runner (STOP file)', 'unregister scheduled task', 'kill leftover agent node.exe of the account',
              $(if ($DeleteAccount) { 'delete local account ' + $Account } else { 'disable local account ' + $Account }),
              'delete ' + $Base)
    note = 'Re-run with -Confirm to execute. Authorized user folders are not touched.'
  }
  Write-Output ($preview | ConvertTo-Json -Depth 5 -Compress)
  exit 2
}
if (Test-Path -LiteralPath $StateDir) {
  try { New-Item -ItemType File -Force -Path (Join-Path $StateDir 'STOP') | Out-Null } catch {}
  Start-Sleep -Seconds 3
}
try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
try { & taskkill.exe /IM node.exe /FI "USERNAME eq $env:COMPUTERNAME\$Account" /F | Out-Null } catch {}
try {
  if ($DeleteAccount) {
    $u = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
    if ($u) { Remove-LocalUser -Name $Account -ErrorAction Stop }
  } else {
    $u = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
    if ($u -and $u.Enabled) { Disable-LocalUser -Name $Account -ErrorAction SilentlyContinue }
  }
} catch {}
$removed = $false
if (Test-Path -LiteralPath $Base) {
  & icacls.exe $Base /grant "*S-1-5-32-544:(OI)(CI)F" /T /C | Out-Null
  Remove-Item -LiteralPath $Base -Recurse -Force
  $removed = -not (Test-Path -LiteralPath $Base)
}
$uAfter = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
$ev = [ordered]@{
  at_utc = [DateTime]::UtcNow.ToString('o')
  action = 'uninstall'
  install_dir = $Base
  task_removed = -not [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
  install_dir_removed = $removed
  account_exists = [bool]$uAfter
  account_enabled = $(if ($uAfter) { [bool]$uAfter.Enabled } else { $false })
  ok = [bool]($removed -and -not [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) -and (-not $uAfter -or -not [bool]$uAfter.Enabled))
}
Write-Output ($ev | ConvertTo-Json -Depth 5 -Compress)
if ($ev.ok) { exit 0 } else { exit 1 }